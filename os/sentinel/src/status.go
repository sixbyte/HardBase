package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
)

// `sentinel status` prints the security posture of every running container:
// hardening, allowed processes, file access, network reachability and the detection
// rules that apply. It shows what the enforcer last reported.

type Check struct {
	Status string `json:"status"` // ok | warn | info
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

type ContainerStatus struct {
	Name           string      `json:"name"`
	Kube           *podRef     `json:"kubernetes,omitempty"`
	Service        string      `json:"service,omitempty"`
	Image          string      `json:"image"`
	State          string      `json:"state"`
	HardBaseImage  bool        `json:"hardbase_image"`
	BuildCheck     string      `json:"build_check"`
	Hardening      []Check     `json:"hardening"`
	AllowedExecs   []string    `json:"allowed_executables,omitempty"`
	ReadOnlyRoot   bool        `json:"read_only_root"`
	WritablePaths  []string    `json:"writable_paths"`
	Networks       []string    `json:"networks"`
	Published      []string    `json:"published_ports,omitempty"`
	Listening      []string    `json:"listening_ports,omitempty"`
	CanReach       []string    `json:"can_reach,omitempty"`
	ExternalEgress bool        `json:"external_egress"`
	Policy         *PolicyView `json:"policy,omitempty"`
	Detections     []string    `json:"detections"`
	Warnings       int         `json:"warnings"`
}

// PolicyView is what the service policy allows, and where the running container differs from it.
type PolicyView struct {
	Source   string   `json:"source"`
	Listen   []string `json:"listen"`
	Connect  []string `json:"connect"`
	Egress   []string `json:"egress"`
	Writable []string `json:"writable"`
	// OnViolation says what happens outside the policy; Enforced which kinds the enforcer covers now.
	OnViolation map[string]string `json:"on_violation"`
	Enforced    map[string]bool   `json:"enforced"`
	Notes       []Check           `json:"notes,omitempty"`
}

func peerString(p Peer) string {
	var parts []string
	for _, x := range []string{p.Service, p.Host, p.CIDR} {
		if x != "" {
			parts = append(parts, x)
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "any address")
	}
	s := strings.Join(parts, " ")
	if len(p.Ports) > 0 {
		s += " " + strings.Join(p.Ports, ",")
	} else {
		s += " any port"
	}
	if p.Note != "" {
		s += " (" + p.Note + ")"
	}
	return s
}

func policyView(pol *Policy, st *ContainerStatus, ci *containerInfo, peers []string, enf *EnforcerState) *PolicyView {
	v := &PolicyView{Source: pol.Source, Listen: pol.Network.Listen, Writable: pol.Writable}
	for _, p := range pol.Network.Connect {
		v.Connect = append(v.Connect, peerString(p))
	}
	for _, p := range pol.Network.Egress {
		v.Egress = append(v.Egress, peerString(p))
	}
	v.OnViolation = map[string]string{}
	for _, k := range []string{kindExec, kindFile, kindNetwork} {
		r := pol.OnViolation.of(k)
		if enf != nil && enf.Mode == modeReport {
			r.Action = actionAllow
		}
		v.OnViolation[k] = r.String()
	}
	v.Enforced = map[string]bool{}
	for _, k := range []string{kindExec, kindFile, kindNetwork} {
		v.Enforced[k] = enf != nil && enf.Checks[k] == "working" && slices.Contains(enf.Containers, shortID(ci.ID))
	}
	note := func(status, name, detail string) { v.Notes = append(v.Notes, Check{status, name, detail}) }
	// ports the image exposes but the policy does not list
	allowed := map[string]bool{}
	for _, l := range pol.Network.Listen {
		if ps, err := parsePort(l); err == nil {
			allowed[fmt.Sprintf("%d/%s", ps.Port, ps.Proto)] = true
		}
	}
	for p := range ci.Config.ExposedPorts {
		if !allowed[p] {
			note("warn", "exposed port not in policy", p+" (listening on it will be detected)")
		}
	}
	// containers the network lets it reach but the policy does not allow
	ok := map[string]bool{}
	for _, p := range pol.Network.Connect {
		if p.Service != "" {
			ok[p.Service] = true
		}
	}
	anyPrivate := false
	for _, p := range pol.Network.Connect {
		if p.Service == "" {
			anyPrivate = true
		}
	}
	for _, peer := range peers {
		if !ok[peer] && !anyPrivate {
			note("info", "reachable but not allowed", peer+" (the network permits it; a connection is detected)")
		}
	}
	for svc := range ok {
		found := ci.Kube != nil // NetworkPolicies decide there; they are not evaluated here
		for _, peer := range peers {
			if peer == svc {
				found = true
			}
		}
		if !found {
			note("info", "allowed but not reachable", svc+" (not on a shared network or not running)")
		}
	}
	if len(pol.Network.Egress) > 0 && !st.ExternalEgress && ci.Kube == nil {
		note("info", "egress allowed but blocked", "only internal networks; the internet is unreachable anyway")
	}
	// writable mounts the policy does not cover
	for _, m := range ci.Mounts {
		if m.RW && !writableMount(pol.Writable, m.Destination) && !(ci.Kube != nil && strings.HasPrefix(m.Destination, "/dev/")) {
			note("warn", "writable mount not in policy", m.Destination+" (writes will be detected)")
		}
	}
	for d := range ci.HostConfig.Tmpfs {
		if !pathCovered(pol.Writable, d) {
			note("warn", "tmpfs not in policy", d+" (writes will be detected)")
		}
	}
	sort.Slice(v.Notes, func(i, j int) bool { return v.Notes[i].Detail < v.Notes[j].Detail })
	return v
}

func pathCovered(list []string, p string) bool {
	for _, w := range list {
		w = strings.TrimSuffix(w, "/")
		if p == w || strings.HasPrefix(p, w+"/") {
			return true
		}
	}
	return false
}

type StatusReport struct {
	Time       string            `json:"time"`
	Host       string            `json:"host"`
	Monitoring map[string]string `json:"monitoring"`
	Containers []ContainerStatus `json:"containers"`
}

type networkInfo struct {
	Name     string `json:"Name"`
	Internal bool   `json:"Internal"`
	Driver   string `json:"Driver"`
}

func (c *DockerClient) get(ctx context.Context, path string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func status(args []string) error {
	asJSON := false
	var filter []string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			filter = append(filter, a)
		}
	}
	enf, err := fetchState()
	if err != nil {
		return err
	}
	if enf.Error != "" {
		return fmt.Errorf("the enforcer cannot read the containers: %s", enf.Error)
	}
	infos := enf.Infos
	netByName := map[string]networkInfo{}
	for _, n := range enf.Networks {
		netByName[n.Name] = n
	}

	prefixes := strings.Split(envOr("HARDBASE_IMAGE_PREFIXES", "hardbase/"), ",")

	falco := false
	for _, ci := range infos {
		if strings.Contains(ci.Config.Image, "falcosecurity/falco") {
			falco = true
		}
	}

	// network name -> members, for "can reach"
	members := map[string][]string{}
	for _, ci := range infos {
		for n := range ci.NetworkSettings.Networks {
			members[n] = append(members[n], displayName(ci))
		}
	}

	rep := StatusReport{Time: enf.Time, Host: hostname, Monitoring: map[string]string{
		"sentinel_rules": "exec-into-container, runtime-hardening, container lifecycle",
		"falco":          map[bool]string{true: "running (kernel-level detection on)", false: "not running (kernel-level detection off; enable with --profile falco)"}[falco],
		"outputs":        outputsSummary(),
		"min_severity":   envOr("MIN_SEVERITY", "info"),
	}}

	policies := readPolicyBundle(envOr("HARDBASE_POLICY_DIR", "/etc/hardbase/policies"))
	if policies == nil {
		rep.Monitoring["policies"] = "none loaded (policy service not run?)"
	} else {
		rep.Monitoring["policies"] = fmt.Sprintf("%d service policies (services/*/policy.yaml)", len(policies))
	}

	if enf.Platform == "kubernetes" {
		rep.Monitoring["sentinel_rules"] = "debug-container, runtime-hardening, container lifecycle"
		rep.Monitoring["falco"] = "not part of the Kubernetes setup"
		if policies != nil {
			rep.Monitoring["policies"] = fmt.Sprintf("%d service policies (ConfigMap)", len(policies))
		}
	}
	if enf.Mode == modeReport {
		rep.Monitoring["enforcer"] = fmt.Sprintf("reporting only, blocks nothing; self-test: exec %s, file %s, network %s; hooks %s",
			enf.Checks[kindExec], enf.Checks[kindFile], enf.Checks[kindNetwork], orDash(enf.Hooks, "network only"))
	} else if enf.Mode == modeObserve {
		rep.Monitoring["enforcer"] = "observing only (nothing outside a policy is blocked beyond the image hardening; set ENFORCE=container or ENFORCE=host in .env)"
	} else {
		rep.Monitoring["enforcer"] = fmt.Sprintf("blocking, runs as %s; self-test: exec %s, file %s, network %s; hooks %s",
			map[string]string{modeContainer: "a container", modeHost: "a host service"}[enf.Mode],
			enf.Checks[kindExec], enf.Checks[kindFile], enf.Checks[kindNetwork], orDash(enf.Hooks, "network only"))
	}
	if len(enf.Missing) > 0 {
		rep.Monitoring["enforcer"] += "; [WARN] " + strings.Join(enf.Missing, "; ")
	}

	for _, ci := range infos {
		name := displayName(ci)
		if len(filter) > 0 && !matchesAny(ci, filter) {
			continue
		}
		rep.Containers = append(rep.Containers, buildStatus(ci, name, managedImage(prefixes, ci.Config.Image), falco, netByName, members, policyFor(policies, ci.Config.Image), enf))
	}
	sort.Slice(rep.Containers, func(i, j int) bool {
		a, b := rep.Containers[i], rep.Containers[j]
		if a.HardBaseImage != b.HardBaseImage {
			return a.HardBaseImage
		}
		return a.Name < b.Name
	})

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printReport(rep)
	return nil
}

func displayName(ci *containerInfo) string {
	if ci.Kube != nil {
		return ci.Kube.Namespace + "/" + ci.Name
	}
	if s := ci.Config.Labels["com.docker.compose.service"]; s != "" {
		return s
	}
	return strings.TrimPrefix(ci.Name, "/")
}

func matchesAny(ci *containerInfo, f []string) bool {
	for _, x := range f {
		if x == displayName(ci) || ci.Kube != nil && (x == ci.Kube.App || x == ci.Kube.Pod) || x == strings.TrimPrefix(ci.Name, "/") {
			return true
		}
	}
	return false
}

func outputsSummary() string {
	o := []string{"stdout"}
	if a := os.Getenv("SYSLOG_ADDR"); a != "" {
		o = append(o, "syslog "+a)
	}
	if u := os.Getenv("WEBHOOK_URL"); u != "" {
		o = append(o, "webhook "+u)
	}
	return strings.Join(o, ", ")
}

func buildStatus(ci *containerInfo, name string, managed, falco bool, nets map[string]networkInfo, members map[string][]string, pol *Policy, enf *EnforcerState) ContainerStatus {
	hc := ci.HostConfig
	st := ContainerStatus{Name: name, Kube: ci.Kube, Service: ci.Config.Labels["com.docker.compose.service"], Image: ci.Config.Image,
		State: ci.State.Status, HardBaseImage: managed, ReadOnlyRoot: hc.ReadonlyRootfs}
	if ci.State.Health != nil {
		st.State += " (" + ci.State.Health.Status + ")"
	}
	switch ci.Config.Labels["io.hardbase.hardened"] {
	case "passed":
		st.BuildCheck = "passed (harden-check.sh)"
	default:
		st.BuildCheck = "not a HardBase-checked image"
	}
	if pol != nil {
		st.AllowedExecs = pol.Executables
	} else if e := ci.Config.Labels["io.hardbase.allowed-executables"]; e != "" {
		st.AllowedExecs = strings.Split(e, ",")
	}

	// --- hardening ---
	add := func(ok bool, name, detail string) {
		s := "ok"
		if !ok {
			s = "warn"
			st.Warnings++
		}
		st.Hardening = append(st.Hardening, Check{s, name, detail})
	}
	u := ci.Config.User
	enforcer := isEnforcer(ci) // root and the host PID namespace are what it is for
	add(enforcer || !(u == "" || u == "0" || u == "root" || strings.HasPrefix(u, "0:")), "non-root user", orDash(u, "root (default)")+map[bool]string{true: " (expected for the enforcer)"}[enforcer])
	add(hc.ReadonlyRootfs, "read-only root filesystem", "")
	dropAll := false
	for _, c := range hc.CapDrop {
		if strings.EqualFold(c, "ALL") {
			dropAll = true
		}
	}
	capDetail := "drop " + orDash(strings.Join(hc.CapDrop, ","), "none") + "; add " + orDash(strings.Join(hc.CapAdd, ","), "none")
	add(dropAll && len(hc.CapAdd) == 0 || dropAll && allowedCaps(ci), "capabilities", capDetail)
	nnp := false
	seccomp, apparmor := "default profile", "default"
	for _, o := range hc.SecurityOpt {
		switch {
		case strings.HasPrefix(o, "no-new-privileges") && !strings.HasSuffix(o, "false"):
			nnp = true
		case strings.HasPrefix(o, "seccomp"):
			seccomp = strings.TrimPrefix(strings.TrimPrefix(o, "seccomp="), "seccomp:")
		case strings.HasPrefix(o, "apparmor"):
			apparmor = strings.TrimPrefix(strings.TrimPrefix(o, "apparmor="), "apparmor:")
		}
	}
	add(nnp, "no-new-privileges", "")
	add(!hc.Privileged, "not privileged", "")
	hostNS := []string{}
	for k, m := range map[string]string{"network": hc.NetworkMode, "pid": hc.PidMode, "ipc": hc.IpcMode} {
		if m == "host" && !(k == "pid" && (enforcer || besideEnforcer(ci))) {
			hostNS = append(hostNS, k)
		}
	}
	sort.Strings(hostNS)
	add(len(hostNS) == 0, "no host namespaces", strings.Join(hostNS, ",")+map[bool]string{true: "pid is expected here"}[(enforcer || besideEnforcer(ci)) && hc.PidMode == "host"])
	sockDetail := "not mounted"
	for _, m := range ci.Mounts {
		if runtimeSocket(m.Source) {
			sockDetail = "mounted (" + m.Source + ")"
		}
	}
	add(sockDetail == "not mounted" || enforcer, "container runtime socket", sockDetail+map[bool]string{true: "; expected: the enforcer reads Docker for sentinel"}[enforcer && sockDetail != "not mounted"])
	add(seccomp != "unconfined", "seccomp", seccomp)
	st.Hardening = append(st.Hardening, Check{"info", "AppArmor", apparmor})
	lim := []string{}
	if hc.Memory > 0 {
		lim = append(lim, fmt.Sprintf("memory %dMiB", hc.Memory>>20))
	}
	if hc.NanoCpus > 0 {
		lim = append(lim, fmt.Sprintf("cpu %.1f", float64(hc.NanoCpus)/1e9))
	}
	if hc.PidsLimit != nil && *hc.PidsLimit > 0 {
		lim = append(lim, fmt.Sprintf("pids %d", *hc.PidsLimit))
	}
	add(len(lim) > 0, "resource limits", orDash(strings.Join(lim, ", "), "none"))

	// --- files ---
	for p, opt := range hc.Tmpfs {
		st.WritablePaths = append(st.WritablePaths, fmt.Sprintf("%s (tmpfs %s)", p, orDash(opt, "defaults")))
	}
	for _, m := range ci.Mounts {
		if m.Type == "tmpfs" {
			continue
		}
		mode := "read-only"
		if m.RW {
			mode = "read-write"
		}
		src := m.Name
		if src == "" {
			src = m.Source
		}
		if m.RW {
			st.WritablePaths = append(st.WritablePaths, fmt.Sprintf("%s (%s %s, %s)", m.Destination, m.Type, src, mode))
		} else {
			st.WritablePaths = append(st.WritablePaths, fmt.Sprintf("%s (%s %s, %s: reads only)", m.Destination, m.Type, src, mode))
		}
	}
	sort.Strings(st.WritablePaths)

	// --- network ---
	reach := map[string]bool{}
	if ci.Kube != nil {
		st.Networks = []string{"pod network; what the NetworkPolicies allow is not shown here"}
		if hc.NetworkMode == "host" {
			st.Networks = []string{"network of the node"}
		}
	}
	for n := range ci.NetworkSettings.Networks {
		ni := nets[n]
		desc := n
		switch {
		case n == "none" || ci.HostConfig.NetworkMode == "none":
			desc += " (no network)"
		case ni.Internal:
			desc += " (internal: no external egress)"
		default:
			desc += " (external egress allowed)"
			st.ExternalEgress = true
		}
		st.Networks = append(st.Networks, desc)
		for _, m := range members[n] {
			if m != name {
				reach[m+" via "+n] = true
			}
		}
	}
	sort.Strings(st.Networks)
	for r := range reach {
		st.CanReach = append(st.CanReach, r)
	}
	sort.Strings(st.CanReach)
	peerSet := map[string]bool{}
	for n := range ci.NetworkSettings.Networks {
		for _, m := range members[n] {
			if m != name {
				peerSet[m] = true
			}
		}
	}
	var peers []string
	for p := range peerSet {
		peers = append(peers, p)
	}
	sort.Strings(peers)
	for p, bs := range hc.PortBindings {
		for _, b := range bs {
			st.Published = append(st.Published, fmt.Sprintf("%s:%s -> %s", orDash(b.HostIP, "0.0.0.0"), b.HostPort, p))
		}
	}
	sort.Strings(st.Published)
	for p := range ci.Config.ExposedPorts {
		st.Listening = append(st.Listening, p)
	}
	sort.Strings(st.Listening)

	// --- detection rules that apply ---
	st.Detections = append(st.Detections, "start / stop / abnormal exit / OOM / unhealthy -> logged")
	if managed {
		exec := "docker exec into this container -> high"
		if ci.Kube != nil {
			exec = "debug container added to the pod -> high"
		}
		st.Detections = append(st.Detections, exec,
			"started with settings that break the hardening policy -> high")
		f := "  (Falco not running: rule inactive)"
		if ci.Kube != nil {
			f = "  (kernel check not active)"
		}
		if falco {
			f = ""
		}
		if ci.Kube == nil {
			st.Detections = append(st.Detections,
				"failed command execution (e.g. /bin/sh, which the image does not have) -> error"+f,
				"write to the read-only root filesystem refused (EROFS) -> warning"+f,
				"execution from /tmp, /dev/shm or memfd -> critical"+f,
				"read of service-account tokens or another process's environ -> error"+f,
				"ptrace / setns / unshare / mount / module load / bpf -> critical"+f)
		}
		if enforcer {
			st.Detections = append(st.Detections, "stopping it, or a check that does not work -> medium / high")
		} else if pol != nil {
			st.Policy = policyView(pol, &st, ci, peers, enf)
			by := func(kind string) string { // the enforcer reports these without Falco
				if st.Policy.Enforced[kind] {
					return ""
				}
				return f
			}
			st.Detections = append(st.Detections,
				"process outside policy executables -> critical"+by(kindExec),
				"file write outside policy writable paths -> high"+by(kindFile),
				"listening on a port not in policy listen -> critical"+by(kindNetwork),
				"connection to a container / private address not in policy connect -> high"+by(kindNetwork),
				"connection to the internet not in policy egress -> critical"+by(kindNetwork))
			for _, n := range st.Policy.Notes {
				if n.Status == "warn" {
					st.Warnings++
				}
			}
		} else {
			st.Detections = append(st.Detections,
				"no policy.yaml for this image: only outbound internet connections are reported -> warning"+f)
		}
	} else if ci.Kube == nil {
		st.Detections = append(st.Detections, "docker exec into this container -> medium")
	}
	return st
}

func allowedCaps(ci *containerInfo) bool {
	allowed := map[string]bool{}
	for _, c := range strings.Split(ci.Config.Labels["hardbase.allow-caps"], ",") {
		allowed[strings.TrimSpace(c)] = true
	}
	for _, c := range ci.HostConfig.CapAdd {
		if !allowed[strings.TrimPrefix(c, "CAP_")] {
			return false
		}
	}
	return true
}

func orDash(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func printReport(r StatusReport) {
	w := os.Stdout
	fmt.Fprintf(w, "HardBase security status   %s   host %s\n\n", r.Time, r.Host)
	fmt.Fprintf(w, "Monitoring\n")
	fmt.Fprintf(w, "  sentinel rules : %s\n", r.Monitoring["sentinel_rules"])
	fmt.Fprintf(w, "  Falco          : %s\n", r.Monitoring["falco"])
	fmt.Fprintf(w, "  enforcer       : %s\n", r.Monitoring["enforcer"])
	fmt.Fprintf(w, "  policies       : %s\n", r.Monitoring["policies"])
	fmt.Fprintf(w, "  outputs        : %s (min severity %s)\n", r.Monitoring["outputs"], r.Monitoring["min_severity"])
	total := 0
	for _, c := range r.Containers {
		total += c.Warnings
		fmt.Fprintf(w, "\n=== %s   %s   [%s]\n", c.Name, c.Image, c.State)
		kind := "third-party image (basic rules only)"
		if c.HardBaseImage {
			kind = "HardBase image, build check " + c.BuildCheck
		}
		fmt.Fprintf(w, "  %s\n", kind)

		fmt.Fprintf(w, "  Hardening\n")
		for _, h := range c.Hardening {
			mark := map[string]string{"ok": "[ OK ]", "warn": "[WARN]", "info": "[INFO]"}[h.Status]
			if h.Detail != "" {
				fmt.Fprintf(w, "    %s %-26s %s\n", mark, h.Name, h.Detail)
			} else {
				fmt.Fprintf(w, "    %s %s\n", mark, h.Name)
			}
		}

		fmt.Fprintf(w, "  Processes\n")
		if len(c.AllowedExecs) > 0 {
			fmt.Fprintf(w, "    allowed executables : %s\n", strings.Join(c.AllowedExecs, " "))
			fmt.Fprintf(w, "    anything else       : not present in the image (no shell); an attempt is detected\n")
		} else {
			fmt.Fprintf(w, "    allowed executables : not declared (third-party image)\n")
		}

		fmt.Fprintf(w, "  Files\n")
		if c.ReadOnlyRoot {
			fmt.Fprintf(w, "    denied  : writes anywhere else (read-only root filesystem)\n")
		} else {
			fmt.Fprintf(w, "    denied  : nothing (root filesystem is writable)\n")
		}
		if len(c.WritablePaths) == 0 {
			fmt.Fprintf(w, "    allowed : none\n")
		}
		for i, p := range c.WritablePaths {
			label := "allowed :"
			if i > 0 {
				label = "         "
			}
			fmt.Fprintf(w, "    %s %s\n", label, p)
		}

		fmt.Fprintf(w, "  Network\n")
		fmt.Fprintf(w, "    networks   : %s\n", orDash(strings.Join(c.Networks, "; "), "none"))
		fmt.Fprintf(w, "    published  : %s\n", orDash(strings.Join(c.Published, ", "), "none (not reachable from the host)"))
		fmt.Fprintf(w, "    listening  : %s\n", orDash(strings.Join(c.Listening, ", "), "none declared"))
		if c.Kube == nil {
			fmt.Fprintf(w, "    can reach  : %s\n", orDash(strings.Join(c.CanReach, ", "), "no other containers"))
		}
		if c.Kube != nil {
			fmt.Fprintf(w, "    internet   : decided by the NetworkPolicies\n")
		} else if c.ExternalEgress {
			fmt.Fprintf(w, "    internet   : allowed\n")
		} else {
			fmt.Fprintf(w, "    internet   : blocked\n")
		}

		if p := c.Policy; p != nil {
			fmt.Fprintf(w, "  Policy (%s)\n", p.Source)
			fmt.Fprintf(w, "    listen      : %s\n", orDash(strings.Join(p.Listen, ", "), "none (any listening port is detected)"))
			fmt.Fprintf(w, "    connect to  : %s\n", orDash(strings.Join(p.Connect, "; "), "none (any connection to a container is detected)"))
			fmt.Fprintf(w, "    internet    : %s\n", orDash(strings.Join(p.Egress, "; "), "none (any outbound connection is detected)"))
			fmt.Fprintf(w, "    always      : %s, replies on listen ports\n", map[bool]string{true: "cluster DNS", false: "Docker DNS 127.0.0.11 (container names)"}[c.Kube != nil])
			var off []string
			for _, k := range []string{kindExec, kindFile, kindNetwork} {
				if !p.Enforced[k] {
					off = append(off, k)
				}
			}
			state := "in force"
			if len(off) == 3 {
				state = "NOT in force: enforcer only observes, or container not covered"
			} else if len(off) > 0 {
				state = "in force except " + strings.Join(off, ", ") + ": the check does not work on this kernel"
			}
			fmt.Fprintf(w, "    outside it  : exec: %s | file: %s | network: %s  (%s)\n",
				p.OnViolation[kindExec], p.OnViolation[kindFile], p.OnViolation[kindNetwork], state)
			for _, n := range p.Notes {
				mark := map[string]string{"ok": "[ OK ]", "warn": "[WARN]", "info": "[INFO]"}[n.Status]
				fmt.Fprintf(w, "    %s %s: %s\n", mark, n.Name, n.Detail)
			}
		}
		fmt.Fprintf(w, "  Detection (what gets reported)\n")
		for _, d := range c.Detections {
			fmt.Fprintf(w, "    - %s\n", d)
		}
	}
	fmt.Fprintf(w, "\nSummary: %d containers, %d hardening warnings\n", len(r.Containers), total)
}
