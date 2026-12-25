package main

// `sentinel enforce`: loads the kernel checks (../bpf/enforce.bpf.c), gives them the policy of
// every running HardBase container, and reports what they saw to sentinel.
//
// The checks run in the kernel and are pinned in /sys/fs/bpf, so they stay in force if this
// process crashes. A normal stop (docker stop) removes them.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

//go:embed enforce.o
var enforceObject []byte

const (
	cgroupRoot     = "/sys/fs/cgroup"
	pinRoot        = "/sys/fs/bpf"
	pinPrefix      = "hardbase-"
	enforcerState  = "enforcer.json"
	hostNameKeep   = time.Hour        // how long an address stays allowed after DNS stops returning it
	reconcileEvery = 30 * time.Second // DNS refresh, policy reload, and a safety net for missed events
)

// ---- mirror of the structs in enforce.bpf.c ----

type bpfContainer struct {
	Mntns            uint32
	Exempt           [2]uint32
	Exec, File, Net_ uint8
	Pad              uint8
}

type bpfPathKey struct {
	Cgid      uint64
	Kind, Pad uint32
	Path      [128]byte
}

type bpfListenKey struct {
	Cgid  uint64
	Port  uint16
	Proto uint8
	Pad   [5]uint8
}

type bpfDestKey struct {
	Prefixlen uint32
	Cgid      uint64
	Proto     uint8
	Pad       uint8
	Port      uint16
	Addr      [16]byte
}

type bpfEvent struct {
	Cgid                    uint64
	Pid, Uid                uint32
	Err                     int32
	Kind, Result, Op, Proto uint8
	Port                    uint16
	Probe                   uint8
	Pad                     [5]uint8
	Addr                    [16]byte
	Comm                    [16]byte
	Path                    [256]byte
}

const (
	bpfExec, bpfFile, bpfConnect, bpfListen, bpfSocket = 1, 2, 3, 4, 5
	resAllowed, resBlocked, resImage                   = 0, 1, 2
)

// ---- loading ----

type kernel struct {
	coll  []*ebpf.Collection
	maps  map[string]*ebpf.Map
	links []link.Link
	hooks string // "lsm" | "fmod_ret" | "" (exec and file checks not available)
	exits bool   // failed attempts are reported
	pin   string // directory of the pinned links, "" if not pinned
}

func (k *kernel) load(spec *ebpf.CollectionSpec, names []string) (*ebpf.Collection, error) {
	sub := spec.Copy()
	for n := range sub.Programs {
		if !slices.Contains(names, n) {
			delete(sub.Programs, n)
		}
	}
	c, err := ebpf.NewCollectionWithOptions(sub, ebpf.CollectionOptions{MapReplacements: k.maps})
	if err == nil {
		k.coll = append(k.coll, c)
	}
	return c, err
}

func bpfLSMActive() bool {
	b, _ := os.ReadFile("/sys/kernel/security/lsm")
	return slices.Contains(strings.Split(strings.TrimSpace(string(b)), ","), "bpf")
}

var hookNames = []string{"exec", "open", "mknod", "mkdir", "symlink", "link", "rename", "truncate", "listen"}

// loadKernel loads and attaches everything. The network checks are required; the others are
// optional because older kernels lack them, and what is missing is reported.
func loadKernel(prefer string) (*kernel, []string, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(enforceObject))
	if err != nil {
		return nil, nil, err
	}
	k := &kernel{maps: map[string]*ebpf.Map{}}
	for name, ms := range spec.Maps {
		if strings.HasPrefix(name, ".") { // read-only data sections are created with each collection
			continue
		}
		m, err := ebpf.NewMap(ms)
		if err != nil {
			return nil, nil, fmt.Errorf("map %s: %w", name, err)
		}
		k.maps[name] = m
	}
	var missing []string

	cg := map[string]ebpf.AttachType{"cg_connect4": ebpf.AttachCGroupInet4Connect, "cg_connect6": ebpf.AttachCGroupInet6Connect,
		"cg_sendmsg4": ebpf.AttachCGroupUDP4Sendmsg, "cg_sendmsg6": ebpf.AttachCGroupUDP6Sendmsg,
		"cg_bind4": ebpf.AttachCGroupInet4Bind, "cg_bind6": ebpf.AttachCGroupInet6Bind,
		"cg_sock_create": ebpf.AttachCGroupInetSockCreate}
	var names []string
	for n := range cg {
		names = append(names, n)
	}
	c, err := k.load(spec, names)
	if err != nil {
		return nil, nil, fmt.Errorf("network checks: %w", err)
	}
	for n, at := range cg {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: cgroupRoot, Attach: at, Program: c.Programs[n]})
		if err != nil {
			k.close()
			return nil, nil, fmt.Errorf("attach %s: %w", n, err)
		}
		k.links = append(k.links, l)
	}

	order := []string{"fmod_ret"}
	if bpfLSMActive() {
		order = []string{"lsm", "fmod_ret"}
	}
	if prefer != "" && prefer != "auto" {
		order = []string{prefer}
	}
	var hookErrs []error
	for _, mode := range order {
		ls, err := k.attachHooks(spec, mode)
		if err == nil {
			k.hooks, hookErrs = mode, nil
			k.links = append(k.links, ls...)
			break
		}
		hookErrs = append(hookErrs, fmt.Errorf("%s: %w", mode, err))
	}
	if k.hooks == "" {
		missing = append(missing, "exec, file and TCP listen checks unavailable: "+strings.ReplaceAll(errors.Join(hookErrs...).Error(), "\n", "; "))
	}
	if n, err := k.attachExits(spec); n == 0 {
		missing = append(missing, fmt.Sprintf("attempts already stopped by the image are not reported: %v", err))
	} else {
		k.exits = true
	}
	return k, missing, nil
}

func (k *kernel) attachHooks(spec *ebpf.CollectionSpec, mode string) (ls []link.Link, err error) {
	prefix := map[string]string{"lsm": "lsm_", "fmod_ret": "mod_"}[mode]
	if prefix == "" {
		return nil, fmt.Errorf("unknown hook type %q", mode)
	}
	var names []string
	for _, h := range hookNames {
		names = append(names, prefix+h)
	}
	c, err := k.load(spec, names)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		var l link.Link
		if mode == "lsm" {
			l, err = link.AttachLSM(link.LSMOptions{Program: c.Programs[n]})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: c.Programs[n]})
		}
		if err != nil {
			for _, x := range ls {
				x.Close()
			}
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		ls = append(ls, l)
	}
	return ls, nil
}

// attachExits hooks the return of the system calls that run programs or create files.
func (k *kernel) attachExits(spec *ebpf.CollectionSpec) (n int, last error) {
	arch := map[string]string{"amd64": "__x64_sys_", "arm64": "__arm64_sys_"}[runtime.GOARCH]
	for _, t := range []struct{ prog, call string }{
		{"exit_exec0", "execve"}, {"exit_exec1", "execveat"},
		{"exit_file0", "open"}, {"exit_file0", "creat"}, {"exit_file0", "mkdir"},
		{"exit_file1", "openat"}, {"exit_file1", "openat2"}, {"exit_file1", "mkdirat"},
	} {
		s := spec.Copy()
		s.Programs[t.prog].AttachTo = arch + t.call
		c, err := k.load(s, []string{t.prog})
		if err == nil {
			var l link.Link
			if l, err = link.AttachTracing(link.TracingOptions{Program: c.Programs[t.prog]}); err == nil {
				k.links = append(k.links, l)
				n++
				continue
			}
		}
		last = fmt.Errorf("%s: %w", t.call, err) // arm64 has no open, creat, mkdir
	}
	return n, last
}

// pinLinks keeps the checks in force if this process dies.
func (k *kernel) pinLinks() error {
	dir := filepath.Join(pinRoot, pinPrefix+strconv.FormatInt(time.Now().UnixNano(), 10))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	k.pin = dir
	for i, l := range k.links {
		if err := l.Pin(filepath.Join(dir, fmt.Sprintf("link%d", i))); err != nil {
			os.RemoveAll(dir)
			k.pin = ""
			return err
		}
	}
	return k.maps["events"].Pin(filepath.Join(dir, "events"))
}

func (k *kernel) close() {
	if k.pin != "" {
		os.RemoveAll(k.pin)
	}
	for _, l := range k.links {
		l.Close()
	}
	for _, c := range k.coll {
		c.Close()
	}
}

func oldPins() []string {
	m, _ := filepath.Glob(filepath.Join(pinRoot, pinPrefix+"*"))
	return m
}

// ---- enforcer ----

type target struct {
	ref    ContainerRef
	image  string
	policy *Policy
	cgid   uint64
	pid    int
	cfg    bpfContainer
	plan   *plan
}

type Enforcer struct {
	dc       *DockerClient
	k        *kernel
	out      *Dispatcher
	prefixes []string
	policies func() map[string]*Policy
	selfCg   uint64
	hostNS   uint32
	stateDir string

	mu      sync.Mutex
	targets map[string]*target // container id
	gone    map[uint64]*target // recently stopped, for events that arrive late
	names   map[string]map[netip.Addr]time.Time
	lost    uint64
	blind   bool
	hooks   string
	checks  map[string]string
	missing []string
	limit   *limiter
}

func nsInum(path string) uint32 {
	t, err := os.Readlink(path) // mnt:[4026531841]
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSuffix(t[strings.IndexByte(t, '[')+1:], "]"), 10, 32)
	return uint32(n)
}

// exited tells a process that has ended (or is a zombie) from one we may not look at.
func exited(pid string) bool {
	_, err := os.Readlink("/proc/" + pid + "/ns/mnt")
	return errors.Is(err, os.ErrNotExist)
}

func cgroupID(pid string) (uint64, error) {
	b, err := os.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(l, "0::"); ok {
			if strings.HasPrefix(p, "/..") {
				return 0, errors.New("the enforcer needs the host's cgroup namespace (cgroup: host)")
			}
			st, err := os.Stat(filepath.Join(cgroupRoot, p))
			if err != nil {
				return 0, err
			}
			return st.Sys().(*syscall.Stat_t).Ino, nil
		}
	}
	return 0, errors.New("cgroup v2 is required")
}

func parentPid(pid int) int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

func (e *Enforcer) managed(image string) bool {
	for _, p := range e.prefixes {
		if p != "" && strings.HasPrefix(image, p) {
			return true
		}
	}
	return false
}

// refreshNames looks up every egress host of every policy, not only the running ones, so that a
// container that starts never waits for DNS before its policy is in force.
func (e *Enforcer) refreshNames(ctx context.Context) {
	names := map[string]bool{}
	for _, p := range e.policies() {
		for _, pe := range p.Network.Egress {
			if pe.Host != "" && !strings.Contains(pe.Host, "*") {
				names[pe.Host] = true
			}
		}
	}
	for name := range names {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		as, err := net.DefaultResolver.LookupNetIP(lctx, "ip", name)
		cancel()
		if err != nil {
			slog.Warn("cannot resolve egress host; keeping the known addresses", "host", name, "err", err)
			continue
		}
		e.mu.Lock()
		seen := e.names[name]
		if seen == nil {
			seen = map[netip.Addr]time.Time{}
			e.names[name] = seen
		}
		for _, a := range as {
			seen[a.Unmap()] = time.Now()
		}
		for a, t := range seen { // DNS rotates addresses: keep recent ones
			if time.Since(t) > hostNameKeep {
				delete(seen, a)
			}
		}
		e.mu.Unlock()
	}
}

// resolve returns the known addresses of name. The caller holds e.mu.
func (e *Enforcer) resolve(name string) []netip.Addr {
	return slices.Collect(maps.Keys(e.names[name]))
}

func b2u(allow bool) uint8 {
	if allow {
		return 1
	}
	return 0
}

// apply puts the policy of one container in force, or updates it.
func (e *Enforcer) apply(ctx context.Context, id string) error {
	ci, err := e.dc.inspect(ctx, id)
	if err != nil {
		return err
	}
	pol := policyFor(e.policies(), ci.Config.Image)
	if !e.managed(ci.Config.Image) || pol == nil || ci.State.Pid == 0 || isEnforcer(ci) {
		return nil
	}
	pid := strconv.Itoa(ci.State.Pid)
	cgid, err := cgroupID(pid)
	if exited(pid) { // a one-shot container that ended while we looked at it: nothing left to protect
		return nil
	}
	if err != nil {
		return err
	}
	if cgid == e.selfCg {
		return nil
	}
	t := &target{image: ci.Config.Image, policy: pol, cgid: cgid, pid: ci.State.Pid,
		ref: ContainerRef{ID: shortID(ci.ID), Name: strings.TrimPrefix(ci.Name, "/"), Image: ci.Config.Image,
			Service: ci.Config.Labels["com.docker.compose.service"], Project: ci.Config.Labels["com.docker.compose.project"]}}
	v := pol.OnViolation
	t.cfg = bpfContainer{Mntns: nsInum("/proc/" + pid + "/ns/mnt"),
		Exempt: [2]uint32{e.hostNS, nsInum(fmt.Sprintf("/proc/%d/ns/mnt", parentPid(ci.State.Pid)))},
		Exec:   b2u(!v.Exec.blocks()), File: b2u(!v.File.blocks()), Net_: b2u(!v.Network.blocks())}
	if t.cfg.Mntns == 0 {
		if exited(pid) {
			return nil
		}
		return fmt.Errorf("cannot read the mount namespace of %s", t.ref.Name)
	}
	if t.cfg.Exempt[1] == t.cfg.Mntns {
		t.cfg.Exempt[1] = t.cfg.Exempt[0]
	}
	t.plan = buildPlan(pol, "/proc/"+pid+"/root", e.resolve)

	old := e.targets[id]
	if old != nil && old.cgid != cgid { // restarted
		e.remove(id)
		old = nil
	}
	if err := e.write(t, old); err != nil {
		if old == nil {
			e.erase(t)
		}
		return err
	}
	if old == nil {
		slog.Info("policy in force", "container", t.ref.Name, "policy", pol.Source,
			"exec", v.Exec.String(), "file", v.File.String(), "network", v.Network.String())
		for _, n := range t.plan.Notes {
			slog.Warn("policy entry not enforced", "container", t.ref.Name, "entry", n)
		}
	}
	e.targets[id] = t
	return nil
}

func (t *target) keys() (paths []bpfPathKey, listens []bpfListenKey, dests map[bpfDestKey]uint8) {
	for p := range t.plan.Paths {
		k := bpfPathKey{Cgid: t.cgid, Kind: bpfExec}
		if p.Kind == kindFile {
			k.Kind = bpfFile
		}
		copy(k.Path[:], p.Path)
		paths = append(paths, k)
	}
	for l := range t.plan.Listens {
		listens = append(listens, bpfListenKey{Cgid: t.cgid, Port: l.Port, Proto: l.Proto})
	}
	dests = map[bpfDestKey]uint8{}
	for d, ok := range t.plan.Dests {
		dests[bpfDestKey{Prefixlen: uint32(96 + d.Prefix.Bits()), Cgid: t.cgid, Proto: d.Proto, Port: d.Port,
			Addr: d.Prefix.Addr().As16()}] = b2u(ok)
	}
	return
}

// write adds the new entries first, switches the container on, then removes stale entries.
func (e *Enforcer) write(t, old *target) error {
	paths, listens, dests := t.keys()
	for _, k := range paths {
		if err := e.k.maps["paths"].Put(k, uint8(1)); err != nil {
			return err
		}
	}
	for _, k := range listens {
		if err := e.k.maps["listens"].Put(k, uint8(1)); err != nil {
			return err
		}
	}
	for k, v := range dests {
		if err := e.k.maps["dests"].Put(k, v); err != nil {
			return err
		}
	}
	if err := e.k.maps["containers"].Put(t.cgid, t.cfg); err != nil {
		return err
	}
	if old == nil {
		return nil
	}
	op, ol, od := old.keys()
	for _, k := range op {
		if !slices.Contains(paths, k) {
			e.k.maps["paths"].Delete(k)
		}
	}
	for _, k := range ol {
		if !slices.Contains(listens, k) {
			e.k.maps["listens"].Delete(k)
		}
	}
	for k := range od {
		if _, ok := dests[k]; !ok {
			e.k.maps["dests"].Delete(k)
		}
	}
	return nil
}

func (e *Enforcer) erase(t *target) {
	e.k.maps["containers"].Delete(t.cgid)
	paths, listens, dests := t.keys()
	for _, k := range paths {
		e.k.maps["paths"].Delete(k)
	}
	for _, k := range listens {
		e.k.maps["listens"].Delete(k)
	}
	for k := range dests {
		e.k.maps["dests"].Delete(k)
	}
}

func (e *Enforcer) remove(id string) {
	if t := e.targets[id]; t != nil {
		e.erase(t)
		delete(e.targets, id)
		e.gone[t.cgid] = t
	}
}

// reconcile brings the kernel in line with the running containers and the current policies.
func (e *Enforcer) reconcile(ctx context.Context) {
	ids, err := e.dc.listRunning(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.setBlind(err)
		return
	}
	e.setBlind(nil)
	clear(e.gone)
	for id := range e.targets {
		if !slices.Contains(ids, id) {
			e.remove(id)
		}
	}
	for _, id := range ids {
		if err := e.apply(ctx, id); err != nil {
			e.failed(id, err)
		}
	}
	e.saveState()
	var n []uint64
	if e.k.maps["lost"].Lookup(uint32(0), &n) == nil {
		var sum uint64
		for _, x := range n {
			sum += x
		}
		if sum > e.lost {
			ev := newEvent("agent", "agent.enforcer_events_lost", SevMedium, "enforcer",
				fmt.Sprintf("%d policy events were not recorded because too many arrived at once (blocking was not affected)", sum-e.lost))
			e.out.Emit(ev)
			e.lost = sum
		}
	}
}

// setBlind reports when Docker cannot be reached: running containers keep their policy, but new
// ones would start without one.
func (e *Enforcer) setBlind(err error) {
	if (err != nil) == e.blind {
		return
	}
	e.blind = err != nil
	ev := newEvent("agent", "agent.enforcer_error", SevHigh, "enforcer", "The enforcer cannot reach Docker: containers started from now on are NOT enforced")
	if err != nil {
		ev.Details = map[string]string{"error": err.Error()}
	} else {
		ev = newEvent("agent", "agent.enforcer_recovered", SevInfo, "enforcer", "The enforcer reaches Docker again")
	}
	e.out.Emit(ev)
}

// failed reports a container that runs without enforcement.
func (e *Enforcer) failed(id string, err error) {
	if !e.limit.allow("fail"+id, time.Now()) {
		return
	}
	ev := newEvent("agent", "agent.enforcer_error", SevHigh, "enforcer", "Policy could not be put in force for container "+shortID(id))
	ev.Container = &ContainerRef{ID: shortID(id)}
	ev.Details = map[string]string{"error": err.Error()}
	e.out.Emit(ev)
}

func (e *Enforcer) watch(ctx context.Context) {
	since := strconv.FormatInt(time.Now().Unix(), 10)
	for ctx.Err() == nil {
		last, err := e.dc.events(ctx, since, func(ev dockerEvent) {
			e.mu.Lock()
			defer e.mu.Unlock()
			switch ev.Action {
			case "start":
				if err := e.apply(ctx, ev.Actor.ID); err != nil {
					// A container that already exited has nothing left to protect
					if ci, ierr := e.dc.inspect(ctx, ev.Actor.ID); ierr == nil && ci.State.Pid != 0 {
						e.failed(ev.Actor.ID, err)
					}
				}
				e.saveState()
			case "die":
				e.remove(ev.Actor.ID)
				e.saveState()
			}
		})
		if last != "" {
			since = last
		}
		if ctx.Err() == nil {
			slog.Warn("docker event stream ended, reconnecting", "err", err)
			e.reconcile(ctx)
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
		}
	}
}

// ---- events ----

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

func (e *Enforcer) find(cgid uint64) *target {
	for _, t := range e.targets {
		if t.cgid == cgid {
			return t
		}
	}
	return e.gone[cgid]
}

var fileOps = map[uint8]string{1: "write", 2: "create", 3: "mkdir", 4: "symlink", 5: "link", 6: "rename", 7: "truncate"}

// describe turns a kernel event into the common format.
func describe(b *bpfEvent, t *target) Event {
	kind, sev, what := kindNetwork, SevCritical, ""
	d := map[string]string{"pid": fmt.Sprint(b.Pid), "comm": cstr(b.Comm[:])}
	proto := map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[b.Proto]
	switch b.Kind {
	case bpfExec:
		kind = kindExec
		d["path"] = cstr(b.Path[:])
		what = "execution of " + d["path"]
	case bpfFile:
		kind, sev = kindFile, SevHigh
		d["path"], d["operation"] = cstr(b.Path[:]), fileOps[b.Op]
		what = "file " + d["operation"] + " outside writable: " + d["path"]
	case bpfConnect:
		a := addrString(b.Addr)
		d["destination"], d["protocol"], d["direction"] = hostPort(a, b.Port), proto, "egress"
		what = "outbound connection to " + d["destination"] + "/" + proto
		if ip, err := netip.ParseAddr(a); err == nil && isPrivate(ip) {
			sev, d["direction"] = SevHigh, "internal"
			what = "internal connection to " + d["destination"] + "/" + proto
		}
	case bpfListen:
		d["port"], d["protocol"], d["direction"] = fmt.Sprint(b.Port), proto, "listen"
		what = fmt.Sprintf("listening on port %d/%s", b.Port, proto)
		if b.Port == 0 {
			what = "listening on a random " + proto + " port"
		}
	case bpfSocket:
		d["protocol"], d["direction"] = fmt.Sprintf("ip-proto-%d", b.Proto), "egress"
		what = "socket of a type the policy cannot allow (" + d["protocol"] + ")"
	}
	r := t.policy.OnViolation.of(kind)
	verb := "Blocked"
	switch b.Result {
	case resAllowed:
		verb = "Allowed (policy says log only)"
		d["action"] = "allowed"
	case resBlocked:
		d["action"], d["blocked_by"] = "blocked", "policy"
	case resImage:
		d["action"], d["blocked_by"], d["error"] = "blocked", "image", syscall.Errno(b.Err).Error()
		sev = map[string]Severity{kindExec: SevHigh, kindFile: SevMedium}[kind]
		what += " (" + d["error"] + ")"
	}
	ev := newEvent("detection", "detection.policy_violation", sev, "enforcer",
		fmt.Sprintf("%s in %s: %s", verb, t.ref.Name, what))
	ev.Rule = "policy-" + kind
	ref := t.ref
	ev.Container = &ref
	ev.Details = d
	if !r.notifies() || b.Probe == 1 {
		ev.logOnly()
	}
	return ev
}

func (e *Enforcer) handle(raw []byte) {
	var b bpfEvent
	if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &b) != nil {
		return
	}
	e.mu.Lock()
	t := e.find(b.Cgid)
	e.mu.Unlock()
	if t == nil { // self-test, or a container that is long gone
		return
	}
	now := time.Now()
	key := fmt.Sprintf("%d|%d|%d|%d|%s|%s|%x|%d|%d", b.Cgid, b.Kind, b.Result, b.Op, cstr(b.Comm[:]), cstr(b.Path[:]), b.Addr, b.Port, b.Proto)
	if !e.limit.allow(key, now) {
		return
	}
	ev := describe(&b, t)
	ev.Process = &ProcessRef{User: fmt.Sprint(b.Uid)}
	// Best effort: the process may have exited already
	if c, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", b.Pid)); err == nil {
		if len(c) > 512 {
			c = c[:512]
		}
		ev.Process.Cmdline = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(string(c), "\x00", " "), "?"))
	}
	if x, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", b.Pid)); err == nil {
		ev.Details["exe"] = x
	}
	e.out.Emit(ev)
}

// limiter passes the first event of each kind per minute and counts the rest, so that a loop in
// a container cannot flood the SIEM.
type limiter struct {
	mu     sync.Mutex
	window time.Time
	seen   map[string]int
	max    int // different events per minute
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen, l.window = map[string]int{}, now
	}
	if _, ok := l.seen[key]; !ok && len(l.seen) >= l.max {
		key = "" // too many different events: only counted
	}
	l.seen[key]++
	return key != "" && l.seen[key] == 1
}

// flush returns how many events were held back since the last window, once a minute.
func (l *limiter) flush(now time.Time) (held int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil || now.Sub(l.window) < time.Minute {
		return 0
	}
	for k, n := range l.seen {
		if k == "" {
			held += n
		} else {
			held += n - 1
		}
	}
	l.seen = nil
	return held
}

func (e *Enforcer) read(r *ringbuf.Reader) {
	for {
		rec, err := r.Read()
		if err != nil {
			return
		}
		e.handle(rec.RawSample)
	}
}

// drainOld reports what the checks recorded while no enforcer was running, then removes them.
func (e *Enforcer) drainOld(dirs []string) {
	for _, dir := range dirs {
		if m, err := ebpf.LoadPinnedMap(filepath.Join(dir, "events"), nil); err == nil {
			if r, err := ringbuf.NewReader(m); err == nil {
				r.SetDeadline(time.Now()) // returns what is there, then stops
				e.read(r)
				r.Close()
			}
			m.Close()
		}
		os.RemoveAll(dir)
	}
}

// ---- self-test: proves that each check really refuses something on this kernel ----

func (e *Enforcer) selfTest() map[string]string {
	res := map[string]string{kindExec: "not available", kindFile: "not available", kindNetwork: "not available"}
	cfg := bpfContainer{Mntns: nsInum("/proc/self/ns/mnt")}
	if err := e.k.maps["containers"].Put(e.selfCg, cfg); err != nil {
		return res
	}
	defer e.k.maps["containers"].Delete(e.selfCg)
	mark := func(kind string, err error) {
		if errors.Is(err, syscall.EPERM) {
			res[kind] = "working"
		} else {
			res[kind] = fmt.Sprintf("not working (%v)", err)
		}
	}
	c, err := net.DialTimeout("tcp", "192.0.2.1:9", 200*time.Millisecond) // documentation address
	if err == nil {
		c.Close()
	}
	mark(kindNetwork, err)
	if e.k.hooks != "" {
		f := filepath.Join(e.stateDir, ".self-test")
		err = os.WriteFile(f, nil, 0o600)
		mark(kindFile, err)
		os.Remove(f)
		mark(kindExec, exec.Command("/app/sentinel", "policy").Run())
	}
	return res
}

// ---- state for `sentinel status` ----

type EnforcerState struct {
	Time       string            `json:"time"`
	Hooks      string            `json:"hooks"`
	Checks     map[string]string `json:"checks"`
	Missing    []string          `json:"missing,omitempty"`
	Containers []string          `json:"containers"` // short ids with a policy in force
}

func (e *Enforcer) saveState() {
	st := EnforcerState{Time: time.Now().UTC().Format(time.RFC3339), Hooks: e.k.hooks, Checks: e.checks, Missing: e.missing}
	for id := range e.targets {
		st.Containers = append(st.Containers, shortID(id))
	}
	slices.Sort(st.Containers)
	b, _ := json.Marshal(st)
	if err := writeAtomic(filepath.Join(e.stateDir, enforcerState), b); err != nil {
		slog.Warn("cannot write state", "err", err)
	}
}

func readEnforcerState(dir string) *EnforcerState {
	b, err := os.ReadFile(filepath.Join(dir, enforcerState))
	var st EnforcerState
	if err != nil || json.Unmarshal(b, &st) != nil {
		return nil
	}
	return &st
}

// ---- command ----

func enforce(args []string) error {
	if len(args) > 0 && args[0] == "off" {
		for _, d := range oldPins() {
			fmt.Println("removing", d)
			os.RemoveAll(d)
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dc, err := newDockerClient(envOr("DOCKER_HOST", "unix:///var/run/docker.sock"))
	if err != nil {
		return err
	}
	e := &Enforcer{dc: dc, prefixes: strings.Split(envOr("HARDBASE_IMAGE_PREFIXES", "hardbase/"), ","),
		policies: cachedPolicies(2 * time.Second), hostNS: nsInum("/proc/1/ns/mnt"), stateDir: envOr("HARDBASE_STATE_DIR", "/run/hardbase"),
		targets: map[string]*target{}, gone: map[uint64]*target{}, names: map[string]map[netip.Addr]time.Time{}, limit: &limiter{max: 500}}
	if e.selfCg, err = cgroupID("self"); err != nil {
		return err
	}
	// sentinel adds the outputs; stdout here is a copy in case sentinel is down
	e.out = NewDispatcher(SevInfo, []Output{&stdoutOutput{}, &relayOutput{webhookOutput{url: envOr("SENTINEL_URL", "http://sentinel:2801") + "/enforcer",
		format: "raw", client: &http.Client{Timeout: 5 * time.Second}}}})
	defer e.out.Close(5 * time.Second)

	old := oldPins()
	k, missing, err := loadKernel(envOr("ENFORCE_HOOKS", "auto"))
	if err != nil {
		ev := newEvent("agent", "agent.enforcer_failed", SevHigh, "enforcer", "The enforcer could not start: policies are NOT enforced")
		ev.Details = map[string]string{"error": err.Error()}
		e.out.Emit(ev)
		return err
	}
	e.k, e.missing = k, missing
	defer k.close()
	rd, err := ringbuf.NewReader(k.maps["events"])
	if err != nil {
		return err
	}
	defer rd.Close()
	e.checks = e.selfTest()
	e.refreshNames(ctx)
	e.reconcile(ctx)
	if err := k.pinLinks(); err != nil {
		e.missing = append(e.missing, fmt.Sprintf("checks end if the enforcer crashes (cannot pin in %s: %v)", pinRoot, err))
	}
	e.drainOld(old) // the new checks are active by now, so there is no gap
	go e.read(rd)
	go e.watch(ctx)

	ev := newEvent("agent", "agent.enforcer_start", SevInfo, "enforcer", "HardBase enforcer started: violations of policy.yaml are handled as on_violation says")
	ev.Details = map[string]string{"hooks": k.hooks}
	for kind, r := range e.checks {
		ev.Details["check_"+kind] = r
		if r != "working" {
			ev.Severity, ev.SeverityID, ev.Type = SevHigh, sevRank[SevHigh], "agent.enforcer_degraded"
			ev.Message = "HardBase enforcer started, but some checks do not work on this kernel"
		}
	}
	if len(e.missing) > 0 {
		ev.Details["missing"] = strings.Join(e.missing, "; ")
	}
	e.out.Emit(ev)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.blind {
			http.Error(w, "cannot reach Docker", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	go http.ListenAndServe("127.0.0.1"+envOr("SENTINEL_LISTEN", ":2801"), mux)

	t := time.NewTicker(reconcileEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			e.refreshNames(ctx)
			e.reconcile(ctx)
			if n := e.limit.flush(time.Now()); n > 0 {
				ev := newEvent("detection", "detection.policy_repeated", SevMedium, "enforcer",
					fmt.Sprintf("%d more policy violations in the last minute were identical to reported ones or over the limit", n))
				e.out.Emit(ev)
			}
		case <-ctx.Done():
			e.out.Emit(newEvent("agent", "agent.enforcer_stop", SevMedium, "enforcer", "HardBase enforcer stopped: policies are no longer enforced"))
			return nil
		}
	}
}

// relayOutput hands every event to sentinel, including the ones that only go to the log.
type relayOutput struct{ webhookOutput }

func (o *relayOutput) Name() string { return "sentinel" }
func (o *relayOutput) IsLog() bool  { return true }

// enforcerHandler receives the enforcer's events and sends them to sentinel's outputs.
func enforcerHandler(out *Dispatcher) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev Event
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&ev) != nil || ev.Type == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ev.Host, ev.Source = hostname, "enforcer"
		out.Emit(ev)
		w.WriteHeader(http.StatusNoContent)
	})
}

// cachedPolicies reads the compiled policies again at most every ttl, so `make policy` takes effect without a restart.
func cachedPolicies(ttl time.Duration) func() map[string]*Policy {
	var mu sync.Mutex
	var at time.Time
	var m map[string]*Policy
	return func() map[string]*Policy {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > ttl {
			if n := readPolicyBundle(envOr("HARDBASE_POLICY_DIR", "/etc/hardbase/policies")); n != nil {
				m = n
			}
			at = time.Now()
		}
		return m
	}
}
