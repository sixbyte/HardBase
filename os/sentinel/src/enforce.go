package main

// `sentinel enforce`: the only part of HardBase that reads Docker or the Kubernetes API. It reports what containers do
// to sentinel (docker.go, kube.go, report.go) and, unless -mode is observe, loads the kernel checks
// (../bpf/enforce.bpf.c) and gives them the policy of every running HardBase container.
//
// The checks run in the kernel and are pinned in /sys/fs/bpf, so they stay in force if this
// process crashes. A normal stop (docker stop) removes them.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"flag"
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
	keep  bool   // close leaves the pinned checks in force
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
func loadKernel(prefer, cgroups string) (*kernel, []string, error) {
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
		l, err := link.AttachCgroup(link.CgroupOptions{Path: cgroups, Attach: at, Program: c.Programs[n]})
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
	if k.pin != "" && !k.keep {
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
	early  time.Time // set while only the cgroup is known, not yet the container (Kubernetes)
}

type Enforcer struct {
	mode     string
	dc       containerSource
	k        *kernel // nil when observing
	out      *Dispatcher
	link     *sentinelLink
	watcher  *Watcher
	dirty    chan struct{} // the state sentinel knows is out of date
	prefixes []string
	policies func() map[string]*Policy
	selfCg   uint64
	hostNS   uint32
	stateDir string
	dns      []netip.Addr // cluster DNS, always allowed (Kubernetes)

	mu      sync.Mutex
	targets map[string]*target // container id
	gone    map[uint64]*target // recently stopped, for events that arrive late
	names   map[string]map[netip.Addr]time.Time
	lost    uint64
	blind   bool
	second  bool            // the warning about a second enforcer was sent
	seen    map[string]bool // containers whose settings were checked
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

func (e *Enforcer) blocks() bool { return e.mode == modeContainer || e.mode == modeHost }

func (e *Enforcer) managed(image string) bool {
	return managedImage(e.prefixes, image)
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
func (e *Enforcer) apply(ci *containerInfo) error {
	if e.k == nil {
		return nil
	}
	id := ci.ID
	pol := policyFor(e.policies(), ci.Config.Image)
	if !e.managed(ci.Config.Image) || pol == nil || isEnforcer(ci) {
		return nil
	}
	if ci.State.Pid == 0 {
		if ci.Kube != nil { // Docker knows that it ended; here the next list tells
			return errors.New("its processes were not found in the cgroup tree of the node")
		}
		return nil
	}
	pid := strconv.Itoa(ci.State.Pid)
	cgid, err := e.dc.cgroupID(ci)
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
		ref: ci.ref()}
	v := pol.OnViolation
	t.cfg = bpfContainer{Mntns: nsInum("/proc/" + pid + "/ns/mnt"),
		Exempt: [2]uint32{e.hostNS, nsInum(fmt.Sprintf("/proc/%d/ns/mnt", parentPid(ci.State.Pid)))},
		Exec:   b2u(!v.Exec.blocks()), File: b2u(!v.File.blocks()), Net_: b2u(!v.Network.blocks())}
	if e.mode == modeReport {
		t.cfg.Exec, t.cfg.File, t.cfg.Net_ = 1, 1, 1
	}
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
	for _, a := range e.dns {
		t.plan.allowDNS(a)
	}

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
			"mode", e.mode, "exec", v.Exec.String(), "file", v.File.String(), "network", v.Network.String())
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
	for id, t := range e.targets {
		if !slices.Contains(ids, id) && time.Since(t.early) > earlyKeep {
			e.remove(id)
		}
	}
	for id := range e.seen {
		if !slices.Contains(ids, id) {
			delete(e.seen, id)
		}
	}
	for _, id := range ids {
		ci, err := e.dc.inspect(ctx, id)
		if err != nil { // most likely just removed; otherwise the next round reports it
			slog.Warn("cannot inspect container", "id", shortID(id), "err", err)
			continue
		}
		if err := e.apply(ci); err != nil {
			e.failed(id, err)
		}
		if !e.seen[id] { // was running before us, or its start event was missed
			e.seen[id] = true
			e.watcher.checkHardening(ci)
		}
		if e.mode == modeHost && isEnforcer(ci) && !e.second {
			e.second = true
			e.out.Emit(newEvent("agent", "agent.enforcer_error", SevMedium, "enforcer",
				"Two enforcers run: the host service and the container "+strings.TrimPrefix(ci.Name, "/")+". Set ENFORCE=host in .env and run docker compose up -d"))
		}
	}
	if e.k == nil {
		return
	}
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
	ev := newEvent("agent", "agent.enforcer_error", SevHigh, "enforcer", "The enforcer cannot reach "+e.dc.title()+": containers are not monitored"+
		map[bool]string{true: ", and those started from now on are NOT enforced"}[e.blocks()])
	if err != nil {
		ev.Details = map[string]string{"error": err.Error()}
	} else {
		ev = newEvent("agent", "agent.enforcer_recovered", SevInfo, "enforcer", "The enforcer reaches "+e.dc.title()+" again")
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
				e.seen[ev.Actor.ID] = true
				ci, err := e.dc.inspect(ctx, ev.Actor.ID)
				if err == nil {
					err = e.apply(ci)
				}
				if err != nil {
					// A container that already exited has nothing left to protect
					if ci, ierr := e.dc.inspect(ctx, ev.Actor.ID); ierr == nil && ci.State.Pid != 0 {
						e.failed(ev.Actor.ID, err)
					}
				}
			case "die":
				if e.k != nil {
					e.remove(ev.Actor.ID)
				}
			}
			if !strings.HasPrefix(ev.Action, "exec_") {
				e.changed()
			}
			select {
			case e.watcher.events <- ev:
			default:
				slog.Error("too many container events, one was not reported", "action", ev.Action)
			}
		})
		if last != "" {
			since = last
		}
		if ctx.Err() == nil {
			slog.Warn("event stream ended, reconnecting", "err", err)
			e.mu.Lock()
			known := e.blind
			e.mu.Unlock()
			if !known {
				ev := newEvent("agent", "agent."+e.dc.kind()+"_disconnected", SevMedium, "enforcer", "Lost the event stream of "+e.dc.title()+"; reconnecting")
				ev.Details = map[string]string{"error": fmt.Sprint(err)}
				e.out.Emit(ev)
			}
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
		verb = "Allowed (log only)"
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
		self, _ := os.Executable()
		mark(kindExec, exec.Command(self, "policy").Run())
	}
	return res
}

// ---- command ----

func newSource(platform, mode string) (containerSource, []netip.Addr, error) {
	switch platform {
	case "docker":
		dc, err := newDockerClient(envOr("DOCKER_HOST", "unix:///var/run/docker.sock"))
		return dc, nil, err
	case "kubernetes":
		if mode == modeHost {
			return nil, nil, fmt.Errorf("-mode %s is not supported on Kubernetes (observe | report | container)", mode)
		}
		kc, err := newKubeClient()
		b, _ := os.ReadFile("/etc/resolv.conf")
		return kc, nameservers(string(b)), err
	}
	return nil, nil, fmt.Errorf("unknown -platform %q (docker | kubernetes)", platform)
}

func enforce(args []string) error {
	if len(args) > 0 && args[0] == "off" {
		for _, d := range oldPins() {
			fmt.Println("removing", d)
			os.RemoveAll(d)
		}
		return nil
	}
	fs := flag.NewFlagSet("enforce", flag.ContinueOnError)
	mode := fs.String("mode", modeContainer, "observe | report | container | host")
	platform := fs.String("platform", "docker", "docker | kubernetes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !slices.Contains([]string{modeObserve, modeReport, modeContainer, modeHost}, *mode) {
		return fmt.Errorf("unknown -mode %q (observe | report | container | host)", *mode)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dc, dns, err := newSource(*platform, *mode)
	if err != nil {
		return err
	}
	prefixes := strings.Split(envOr("HARDBASE_IMAGE_PREFIXES", "hardbase/"), ",")
	link := newLink(*mode, dc)
	// sentinel adds the outputs; stdout here is a copy in case sentinel is down
	out := NewDispatcher(SevInfo, []Output{&stdoutOutput{}, &relayOutput{link}})
	defer out.Close(5 * time.Second)
	e := &Enforcer{mode: *mode, dc: dc, dns: dns, out: out, link: link, prefixes: prefixes, dirty: make(chan struct{}, 1),
		watcher:  &Watcher{dc: dc, out: out, prefixes: prefixes, cache: map[string]*containerInfo{}, events: make(chan dockerEvent, 4096)},
		policies: cachedPolicies(2*time.Second, policyDirEnv), stateDir: envOr("HARDBASE_STATE_DIR", "/run/hardbase"),
		targets: map[string]*target{}, gone: map[uint64]*target{}, seen: map[string]bool{},
		names: map[string]map[netip.Addr]time.Time{}, limit: &limiter{max: 500}}
	if e.mode == modeHost {
		if err := link.locate(ctx); err != nil {
			slog.Warn("sentinel not found yet; using the last known policies", "err", err)
		}
		e.policies = hostPolicies(link, e.stateDir)
	}
	if e.mode == modeObserve {
		e.reconcile(ctx)
		e.out.Emit(newEvent("agent", "agent.enforcer_start", SevInfo, "enforcer", "HardBase enforcer started in observe mode: containers are monitored, nothing is blocked"))
	} else {
		done, err := e.startEnforcing(ctx)
		if err != nil {
			// Keep monitoring: that needs nothing from the kernel
			what := "policies are NOT enforced"
			if !e.blocks() {
				what = "violations of a policy are NOT reported"
			}
			ev := newEvent("agent", "agent.enforcer_failed", SevHigh, "enforcer", "The kernel checks do not work on this host: "+what+". Start, stop and settings of containers are still monitored")
			ev.Details = map[string]string{"error": err.Error()}
			e.out.Emit(ev)
			e.checks = map[string]string{kindExec: "not available", kindFile: "not available", kindNetwork: "not available"}
			e.missing = []string{what + ": " + err.Error()}
			e.reconcile(ctx)
		} else {
			defer done()
		}
	}
	go e.watcher.Run(ctx)
	go e.watch(ctx)
	go e.reportState(ctx)
	if kc, ok := dc.(*KubeClient); ok && e.k != nil {
		go e.early(ctx, kc)
	}
	if e.mode != modeHost { // health check of the container; the host service opens no port
		go e.serveHealth()
	}

	t := time.NewTicker(reconcileEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if e.mode == modeHost {
				if err := link.locate(ctx); err != nil {
					slog.Warn("sentinel not found", "err", err)
				}
			}
			if e.k != nil {
				e.refreshNames(ctx)
			}
			e.reconcile(ctx)
			if n := e.limit.flush(time.Now()); n > 0 {
				ev := newEvent("detection", "detection.policy_repeated", SevMedium, "enforcer",
					fmt.Sprintf("%d more policy violations in the last minute were identical to reported ones or over the limit", n))
				e.out.Emit(ev)
			}
		case <-ctx.Done():
			msg := "HardBase enforcer stopped: containers are no longer monitored"
			if e.k != nil && e.blocks() {
				msg += " and policies are no longer enforced"
				if e.k.keep {
					msg = "HardBase enforcer stopped: running containers keep their policy, but new ones start without one"
				}
			}
			e.out.Emit(newEvent("agent", "agent.enforcer_stop", SevMedium, "enforcer", msg))
			return nil
		}
	}
}

// startEnforcing loads the kernel checks, proves that they work, and applies the policies.
func (e *Enforcer) startEnforcing(ctx context.Context) (done func(), err error) {
	e.hostNS = nsInum("/proc/1/ns/mnt")
	if e.selfCg, err = e.dc.selfCgroup(); err != nil {
		return nil, err
	}
	old := oldPins()
	k, missing, err := loadKernel(envOr("ENFORCE_HOOKS", "auto"), e.dc.cgroupMount())
	if err != nil {
		return nil, err
	}
	rd, err := ringbuf.NewReader(k.maps["events"])
	if err != nil {
		k.close()
		return nil, err
	}
	e.k, e.missing = k, missing
	e.checks = e.selfTest()
	e.refreshNames(ctx)
	e.reconcile(ctx)
	if !e.blocks() {
		// Nothing to keep in force after a crash
	} else if err := k.pinLinks(); err != nil {
		e.missing = append(e.missing, fmt.Sprintf("checks end if the enforcer crashes (cannot pin in %s: %v)", pinRoot, err))
	} else {
		// Kubernetes replaces the pod at every change of the image or a policy. The checks stay until
		// the next enforcer has loaded its own (drainOld), also if that one only reports.
		k.keep = e.dc.kind() == "kubernetes"
	}
	e.drainOld(old) // the new checks are active by now, so there is no gap
	go e.read(rd)

	ev := newEvent("agent", "agent.enforcer_start", SevInfo, "enforcer", "HardBase enforcer started: violations of policy.yaml are handled as on_violation says")
	if !e.blocks() {
		ev.Message = "HardBase enforcer started in report mode: violations of policy.yaml are reported, nothing is blocked"
	}
	ev.Details = map[string]string{"hooks": k.hooks, "mode": e.mode}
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
	return func() { rd.Close(); k.close() }, nil
}

func (e *Enforcer) serveHealth() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.blind {
			http.Error(w, "cannot reach "+e.dc.title(), http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	if err := http.ListenAndServe(strings.TrimPrefix(selfURL(), "http://"), mux); err != nil {
		slog.Error("health check", "err", err)
	}
}

func policyDirEnv() string { return envOr("HARDBASE_POLICY_DIR", "/etc/hardbase/policies") }

// cachedPolicies reads the compiled policies again at most every ttl, so `make policy` takes effect without a restart.
func cachedPolicies(ttl time.Duration, dir func() string) func() map[string]*Policy {
	var mu sync.Mutex
	var at time.Time
	var m map[string]*Policy
	return func() map[string]*Policy {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > ttl {
			if n := readPolicyBundle(dir()); n != nil {
				m = n
			}
			at = time.Now()
		}
		return m
	}
}
