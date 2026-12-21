package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// `sentinel status` prints the security posture of every running container:
// hardening, allowed processes, file access, network reachability and the detection
// rules that apply. It reads Docker through the same read-only proxy as the monitor.

type Check struct {
	Status string `json:"status"` // ok | warn | info
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

type ContainerStatus struct {
	Name           string   `json:"name"`
	Service        string   `json:"service,omitempty"`
	Image          string   `json:"image"`
	State          string   `json:"state"`
	SecureOSImage  bool     `json:"secureos_image"`
	BuildCheck     string   `json:"build_check"`
	Hardening      []Check  `json:"hardening"`
	AllowedExecs   []string `json:"allowed_executables,omitempty"`
	ReadOnlyRoot   bool     `json:"read_only_root"`
	WritablePaths  []string `json:"writable_paths"`
	Networks       []string `json:"networks"`
	Published      []string `json:"published_ports,omitempty"`
	Listening      []string `json:"listening_ports,omitempty"`
	CanReach       []string `json:"can_reach,omitempty"`
	ExternalEgress bool     `json:"external_egress"`
	Detections     []string `json:"detections"`
	Warnings       int      `json:"warnings"`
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
	dc, err := newDockerClient(envOr("DOCKER_HOST", "unix:///var/run/docker.sock"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ids, err := dc.listRunning(ctx)
	if err != nil {
		return err
	}
	var nets []networkInfo
	if err := dc.get(ctx, "/networks", &nets); err != nil {
		return err
	}
	netByName := map[string]networkInfo{}
	for _, n := range nets {
		netByName[n.Name] = n
	}

	prefixes := strings.Split(envOr("SECUREOS_IMAGE_PREFIXES", "secureos/"), ",")
	managed := func(img string) bool {
		for _, p := range prefixes {
			if p != "" && strings.HasPrefix(img, p) {
				return true
			}
		}
		return false
	}

	self, _ := os.Hostname()
	var infos []*containerInfo
	falco := false
	for _, id := range ids {
		ci, err := dc.inspect(ctx, id)
		if err != nil {
			continue
		}
		if self != "" && strings.HasPrefix(id, self) && ci.Config.Labels["com.docker.compose.oneoff"] == "True" {
			continue // a one-off `docker compose run ... sentinel status` container
		}
		if strings.Contains(ci.Config.Image, "falcosecurity/falco") {
			falco = true
		}
		infos = append(infos, ci)
	}

	// network name -> members, for "can reach"
	members := map[string][]string{}
	for _, ci := range infos {
		for n := range ci.NetworkSettings.Networks {
			members[n] = append(members[n], displayName(ci))
		}
	}

	rep := StatusReport{Time: time.Now().UTC().Format(time.RFC3339), Host: hostname, Monitoring: map[string]string{
		"sentinel_rules": "exec-into-container, runtime-hardening, container lifecycle",
		"falco":          map[bool]string{true: "running (kernel-level detection on)", false: "not running (kernel-level detection off; enable with --profile falco)"}[falco],
		"outputs":        outputsSummary(),
		"min_severity":   envOr("MIN_SEVERITY", "info"),
	}}

	for _, ci := range infos {
		name := displayName(ci)
		if len(filter) > 0 && !matchesAny(ci, filter) {
			continue
		}
		rep.Containers = append(rep.Containers, buildStatus(ci, name, managed(ci.Config.Image), falco, netByName, members))
	}
	sort.Slice(rep.Containers, func(i, j int) bool {
		a, b := rep.Containers[i], rep.Containers[j]
		if a.SecureOSImage != b.SecureOSImage {
			return a.SecureOSImage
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
	if s := ci.Config.Labels["com.docker.compose.service"]; s != "" {
		return s
	}
	return strings.TrimPrefix(ci.Name, "/")
}

func matchesAny(ci *containerInfo, f []string) bool {
	for _, x := range f {
		if x == displayName(ci) || x == strings.TrimPrefix(ci.Name, "/") {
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

func buildStatus(ci *containerInfo, name string, managed, falco bool, nets map[string]networkInfo, members map[string][]string) ContainerStatus {
	hc := ci.HostConfig
	st := ContainerStatus{Name: name, Service: ci.Config.Labels["com.docker.compose.service"], Image: ci.Config.Image,
		State: ci.State.Status, SecureOSImage: managed, ReadOnlyRoot: hc.ReadonlyRootfs}
	if ci.State.Health != nil {
		st.State += " (" + ci.State.Health.Status + ")"
	}
	switch ci.Config.Labels["io.secureos.hardened"] {
	case "passed":
		st.BuildCheck = "passed (harden-check.sh)"
	default:
		st.BuildCheck = "not a SecureOS-checked image"
	}
	if e := ci.Config.Labels["io.secureos.allowed-executables"]; e != "" {
		st.AllowedExecs = strings.Fields(e)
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
	add(!(u == "" || u == "0" || u == "root" || strings.HasPrefix(u, "0:")), "non-root user", orDash(u, "root (default)"))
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
	seccomp, apparmor := "Docker default profile", "default"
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
		if m == "host" {
			hostNS = append(hostNS, k)
		}
	}
	sort.Strings(hostNS)
	add(len(hostNS) == 0, "no host namespaces", strings.Join(hostNS, ","))
	sockDetail := "not mounted"
	for _, m := range ci.Mounts {
		if strings.HasSuffix(m.Source, "docker.sock") {
			sockDetail = "mounted (" + m.Source + ")"
		}
	}
	add(sockDetail == "not mounted", "Docker socket", sockDetail)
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
		st.Detections = append(st.Detections,
			"docker exec into this container -> high",
			"started with settings that break the hardening policy -> high")
		f := "  (Falco not running: rule inactive)"
		if falco {
			f = ""
		}
		st.Detections = append(st.Detections,
			"process outside allowed executables -> critical"+f,
			"execution from /tmp, /dev/shm or memfd -> critical"+f,
			"file write outside writable paths -> error"+f,
			"read of service-account tokens or another process's environ -> error"+f,
			"ptrace / setns / unshare / mount / module load / bpf -> critical"+f)
		img := ci.Config.Image
		if strings.Contains(img, "/postgres") || strings.Contains(img, "/redis") {
			st.Detections = append(st.Detections, "outbound connection to a non-private address -> critical"+f)
		}
	} else {
		st.Detections = append(st.Detections, "docker exec into this container -> medium")
	}
	return st
}

func allowedCaps(ci *containerInfo) bool {
	allowed := map[string]bool{}
	for _, c := range strings.Split(ci.Config.Labels["secureos.allow-caps"], ",") {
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
	fmt.Fprintf(w, "SecureOS security status   %s   host %s\n\n", r.Time, r.Host)
	fmt.Fprintf(w, "Monitoring\n")
	fmt.Fprintf(w, "  sentinel rules : %s\n", r.Monitoring["sentinel_rules"])
	fmt.Fprintf(w, "  Falco          : %s\n", r.Monitoring["falco"])
	fmt.Fprintf(w, "  outputs        : %s (min severity %s)\n", r.Monitoring["outputs"], r.Monitoring["min_severity"])
	total := 0
	for _, c := range r.Containers {
		total += c.Warnings
		fmt.Fprintf(w, "\n=== %s   %s   [%s]\n", c.Name, c.Image, c.State)
		kind := "third-party image (basic rules only)"
		if c.SecureOSImage {
			kind = "SecureOS image, build check " + c.BuildCheck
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
		fmt.Fprintf(w, "    can reach  : %s\n", orDash(strings.Join(c.CanReach, ", "), "no other containers"))
		if c.ExternalEgress {
			fmt.Fprintf(w, "    internet   : allowed\n")
		} else {
			fmt.Fprintf(w, "    internet   : blocked\n")
		}

		fmt.Fprintf(w, "  Detection (what gets reported)\n")
		for _, d := range c.Detections {
			fmt.Fprintf(w, "    - %s\n", d)
		}
	}
	fmt.Fprintf(w, "\nSummary: %d containers, %d hardening warnings\n", len(r.Containers), total)
}
