package main

// Service policies: what each HardBase image may execute, write, listen on and connect to.
// They are written before the build as services/<name>/policy.yaml, checked by
// `sentinel policy check`, and compiled by `sentinel policy compile` into Falco rules
// and a JSON bundle that `sentinel status` displays.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Policy is one services/<name>/policy.yaml.
type Policy struct {
	// Image is the last path element of the image repository: "nginx" matches
	// hardbase/nginx and ghcr.io/<owner>/hardbase/nginx.
	Image       string   `yaml:"image" json:"image"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Executables []string `yaml:"executables" json:"executables"`
	Writable    []string `yaml:"writable" json:"writable"`
	Network     struct {
		// Listen: ports this service accepts connections (TCP) or datagrams (UDP) on.
		// Replies to these are never treated as outbound traffic.
		Listen []string `yaml:"listen" json:"listen"`
		// Connect: connections to other containers or private networks (10/8, 172.16/12, 192.168/16).
		Connect []Peer `yaml:"connect" json:"connect"`
		// Egress: connections to public addresses. Empty means none: any is a detection.
		Egress []Peer `yaml:"egress" json:"egress"`
	} `yaml:"network" json:"network"`
	// OnViolation: block or allow, and notify or not, per kind of violation.
	OnViolation OnViolation `yaml:"on_violation" json:"on_violation"`
	Source      string      `yaml:"-" json:"source"`
}

// Peer is an allowed destination. Every field is optional; ports are "8080/tcp", "53/udp" or "443" (= tcp).
type Peer struct {
	Service string   `yaml:"service,omitempty" json:"service,omitempty"` // compose service (connect only)
	Host    string   `yaml:"host,omitempty" json:"host,omitempty"`       // DNS name (egress only)
	CIDR    string   `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	Ports   []string `yaml:"ports,omitempty" json:"ports,omitempty"`
	Note    string   `yaml:"note,omitempty" json:"note,omitempty"`
}

type portSpec struct {
	Port  int
	Proto string
}

var (
	imageRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	serviceRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	hostRe    = regexp.MustCompile(`^[a-zA-Z0-9*][a-zA-Z0-9.-]*$`)
	pathRe    = regexp.MustCompile(`^/[A-Za-z0-9._/*+@-]*$`)
)

func parsePort(s string) (portSpec, error) {
	p, proto, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		proto = "tcp"
	}
	proto = strings.ToLower(proto)
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || (proto != "tcp" && proto != "udp") {
		return portSpec{}, fmt.Errorf("invalid port %q (want 8080/tcp or 53/udp)", s)
	}
	return portSpec{n, proto}, nil
}

func (p *Policy) validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if !imageRe.MatchString(p.Image) {
		bad("image: %q must be the last part of the image name, e.g. nginx", p.Image)
	}
	if len(p.Executables) == 0 {
		bad("executables: list at least one")
	}
	for _, e := range p.Executables {
		if !pathRe.MatchString(e) {
			bad("executables: %q must be an absolute path", e)
		}
	}
	for _, w := range p.Writable {
		if !pathRe.MatchString(w) || w == "/" {
			bad("writable: %q must be an absolute path other than /", w)
		}
	}
	for _, l := range p.Network.Listen {
		if _, err := parsePort(l); err != nil {
			bad("network.listen: %v", err)
		}
	}
	check := func(kind string, peers []Peer) {
		for i, pe := range peers {
			if pe.Service != "" && !serviceRe.MatchString(pe.Service) {
				bad("network.%s[%d].service: invalid name %q", kind, i, pe.Service)
			}
			if pe.Host != "" && !hostRe.MatchString(pe.Host) {
				bad("network.%s[%d].host: invalid name %q", kind, i, pe.Host)
			}
			if pe.CIDR != "" {
				if _, _, err := net.ParseCIDR(pe.CIDR); err != nil {
					bad("network.%s[%d].cidr: %v", kind, i, err)
				}
			}
			if pe.Service == "" && pe.Host == "" && pe.CIDR == "" && len(pe.Ports) == 0 {
				bad("network.%s[%d]: give at least one of service, host, cidr, ports", kind, i)
			}
			for _, po := range pe.Ports {
				if _, err := parsePort(po); err != nil {
					bad("network.%s[%d].ports: %v", kind, i, err)
				}
			}
		}
	}
	if err := p.OnViolation.setDefaults(); err != nil {
		bad("%v", err)
	}
	check("connect", p.Network.Connect)
	check("egress", p.Network.Egress)
	for i, pe := range p.Network.Egress {
		if pe.Service != "" {
			bad("network.egress[%d]: service is for connect (containers); use host or cidr", i)
		}
	}
	for i, pe := range p.Network.Connect {
		if pe.Host != "" {
			bad("network.connect[%d]: host is for egress; name the container with service", i)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s:\n  %s", p.Source, strings.Join(errs, "\n  "))
	}
	return nil
}

// loadPolicies reads policy.yaml files from the given files or directories (searched recursively).
func loadPolicies(paths []string) ([]*Policy, error) {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && d.Name() == "policy.yaml" {
				files = append(files, f)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	var out []*Policy
	seen := map[string]string{}
	var errs []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var p Policy
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		p.Source = f
		if err := p.validate(); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if prev, ok := seen[p.Image]; ok {
			errs = append(errs, fmt.Sprintf("%s: image %q is already defined in %s", f, p.Image, prev))
			continue
		}
		seen[p.Image] = f
		out = append(out, &p)
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "\n"))
	}
	return out, nil
}

// ---- Falco rule generation ----

func q(s string) string { return strconv.Quote(s) }

func ident(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(s))
}

// portCond matches the remote (or local) port and protocol of the event's socket.
func portCond(ports []string, field string) string {
	byProto := map[string][]string{}
	for _, s := range ports {
		ps, _ := parsePort(s)
		byProto[ps.Proto] = append(byProto[ps.Proto], strconv.Itoa(ps.Port))
	}
	var parts []string
	for _, proto := range []string{"tcp", "udp"} {
		if l := byProto[proto]; len(l) > 0 {
			parts = append(parts, fmt.Sprintf("(fd.l4proto = %s and %s in (%s))", proto, field, strings.Join(l, ", ")))
		}
	}
	return strings.Join(parts, " or ")
}

// peerCond is the Falco condition for one allowed destination.
func peerCond(pe Peer) string {
	var c []string
	if pe.CIDR != "" {
		c = append(c, fmt.Sprintf("fd.rnet in (%s)", q(pe.CIDR)))
	}
	if pe.Host != "" {
		c = append(c, fmt.Sprintf("fd.rip.name = %s", q(pe.Host)))
	}
	if len(pe.Ports) > 0 {
		c = append(c, "("+portCond(pe.Ports, "fd.rport")+")")
	}
	if len(c) == 0 { // a service without ports: any port (the network already limits who is reachable)
		return "always_true"
	}
	return "(" + strings.Join(c, " and ") + ")"
}

func anyOf(conds []string) string {
	if len(conds) == 0 {
		return "never_true"
	}
	return "(" + strings.Join(conds, " or ") + ")"
}

func execCond(exes []string) string {
	var exact, globs []string
	for _, e := range exes {
		if strings.ContainsAny(e, "*?[") {
			globs = append(globs, fmt.Sprintf("proc.exepath glob %s", q(e)))
		} else {
			exact = append(exact, q(e))
		}
	}
	var c []string
	if len(exact) > 0 {
		c = append(c, "proc.exepath in ("+strings.Join(exact, ", ")+")")
	}
	c = append(c, globs...)
	return anyOf(c)
}

func writeCond(paths []string) string {
	c := []string{`fd.name startswith "/dev/"`, `fd.name startswith "/proc/self/"`}
	for _, p := range paths {
		p = strings.TrimSuffix(p, "/")
		c = append(c, fmt.Sprintf("fd.name = %s or fd.name startswith %s", q(p), q(p+"/")))
	}
	return anyOf(c)
}

func generateFalco(ps []*Policy) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# GENERATED by `sentinel policy compile` from the policy.yaml files below. Do not edit.\n")
	w("# Shared macros (hardbase_container, hardbase_conn, ...) are in hardbase_rules.yaml.\n")
	for _, p := range ps {
		w("#   %s -> %s\n", p.Source, p.Image)
	}
	var imgs []string
	for _, p := range ps {
		imgs = append(imgs, fmt.Sprintf("hardbase_img_%s", ident(p.Image)))
	}
	for _, p := range ps {
		id := ident(p.Image)
		m := "hardbase_img_" + id
		fields := "container.id=%container.id container.name=%container.name container.image.repository=%container.image.repository"
		w("\n# ---- %s (%s) ----\n", p.Image, p.Source)
		w("- macro: %s\n  condition: hardbase_container and (container.image.repository = %s or container.image.repository endswith %s or container.image.repository endswith %s)\n",
			m, q("hardbase/"+p.Image), q("/hardbase/"+p.Image), q("/"+formerRegistryPath+"/"+p.Image))

		w("\n- rule: HardBase %s Unexpected Process\n", p.Image)
		w("  desc: A process outside executables in %s\n", p.Source)
		w("  condition: spawned_process and %s and not %s\n", m, execCond(p.Executables))
		w("  output: Unexpected process in %s (exe=%%proc.exepath cmdline=%%proc.cmdline parent=%%proc.pname user=%%user.name %s)\n", p.Image, fields)
		w("  priority: CRITICAL\n  tags: [hardbase, policy, process, mitre_execution]\n")

		w("\n- rule: HardBase %s Unexpected File Write\n", p.Image)
		w("  desc: A write outside writable in %s\n", p.Source)
		w("  condition: open_write and %s and not %s\n", m, writeCond(p.Writable))
		w("  output: Unexpected file write in %s (file=%%fd.name exe=%%proc.exepath %s)\n", p.Image, fields)
		w("  priority: ERROR\n  tags: [hardbase, policy, filesystem, mitre_persistence]\n")

		listen := "never_true"
		if len(p.Network.Listen) > 0 {
			listen = "(" + portCond(p.Network.Listen, "fd.lport") + ")"
		}
		w("\n- rule: HardBase %s Unexpected Listen\n", p.Image)
		w("  desc: A port opened for incoming traffic that is not in network.listen of %s (e.g. a bind shell)\n", p.Source)
		w("  condition: hardbase_server_socket and %s and not %s\n", m, listen)
		w("  output: Unexpected listening port in %s (port=%%fd.lport proto=%%fd.l4proto exe=%%proc.exepath %s)\n", p.Image, fields)
		w("  priority: CRITICAL\n  tags: [hardbase, policy, network, mitre_command_and_control]\n")

		// UDP has no connections: a reply from a listening port looks like an outbound datagram
		reply := "never_true"
		if l := portCond(filterProto(p.Network.Listen, "udp"), "fd.lport"); l != "" {
			reply = "(" + l + ")"
		}
		var conn, egr []string
		for _, pe := range p.Network.Connect {
			conn = append(conn, peerCond(pe))
		}
		for _, pe := range p.Network.Egress {
			egr = append(egr, peerCond(pe))
		}
		w("\n- rule: HardBase %s Unexpected Internal Connection\n", p.Image)
		w("  desc: A connection to a private address that network.connect of %s does not allow (lateral movement)\n", p.Source)
		w("  condition: hardbase_conn and hardbase_private_dest and %s and not %s and not %s\n", m, reply, anyOf(conn))
		w("  output: Unexpected internal connection from %s (dest=%%fd.rip:%%fd.rport proto=%%fd.l4proto exe=%%proc.exepath %s)\n", p.Image, fields)
		w("  priority: ERROR\n  tags: [hardbase, policy, network, mitre_lateral_movement]\n")

		w("\n- rule: HardBase %s Unexpected Egress\n", p.Image)
		w("  desc: A connection to a public address that network.egress of %s does not allow (exfiltration, C2)\n", p.Source)
		w("  condition: hardbase_conn and not hardbase_private_dest and %s and not %s and not %s\n", m, reply, anyOf(egr))
		w("  output: Unexpected outbound connection from %s (dest=%%fd.rip:%%fd.rport name=%%fd.rip.name proto=%%fd.l4proto exe=%%proc.exepath %s)\n", p.Image, fields)
		w("  priority: CRITICAL\n  tags: [hardbase, policy, network, mitre_exfiltration]\n")
	}
	// HardBase images without a policy still get a basic egress rule
	w("\n# ---- HardBase images without a policy.yaml ----\n")
	w("- macro: hardbase_has_policy\n  condition: %s\n", anyOf(imgs))
	w("\n- rule: HardBase Egress Without Policy\n")
	w("  desc: A HardBase image that has no policy.yaml connected to a public address\n")
	w("  condition: hardbase_conn and not hardbase_private_dest and hardbase_container and not hardbase_has_policy\n")
	w("  output: Outbound connection from a HardBase image without a policy (dest=%%fd.rip:%%fd.rport proto=%%fd.l4proto exe=%%proc.exepath container.id=%%container.id container.name=%%container.name container.image.repository=%%container.image.repository)\n")
	w("  priority: WARNING\n  tags: [hardbase, policy, network]\n")
	return b.String()
}

func filterProto(ports []string, proto string) []string {
	var out []string
	for _, s := range ports {
		if ps, err := parsePort(s); err == nil && ps.Proto == proto {
			out = append(out, s)
		}
	}
	return out
}

// ---- command ----

// CI publishes to ghcr.io/<owner>/hardbase. Until December 2026 it was <owner>/secureos, the former
// project name; hosts still running those images must stay monitored.
// Keep both in sync with REGISTRY in .github/workflows/ and hardbase_container in hardbase_rules.yaml.
const (
	registryPath       = "hardbase"
	formerRegistryPath = "secureos"
)

// managedImage reports whether an image is HardBase-managed: its name starts with one of prefixes
// (HARDBASE_IMAGE_PREFIXES), or it comes from a path CI publishes to, in any registry. The second
// part does not depend on settings, so a host with an outdated compose.yaml cannot silently lose
// monitoring and blocking. It matches the same names as hardbase_container in hardbase_rules.yaml.
func managedImage(prefixes []string, image string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(image, p) {
			return true
		}
	}
	return strings.HasPrefix(image, registryPath+"/") ||
		strings.Contains(image, "/"+registryPath+"/") ||
		strings.Contains(image, "/"+formerRegistryPath+"/")
}

const policyBundle = "policies.json"
const falcoRulesFile = "hardbase_policy_rules.yaml"

func policyCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sentinel policy check|compile|bundle|k8s [-o dir] [-root prefix] [-manifests dir] <policy.yaml or dir>...")
	}
	fsAll := flag.NewFlagSet("policy "+args[0], flag.ContinueOnError)
	outDir := fsAll.String("o", "", "output directory (compile)")
	root := fsAll.String("root", "", "path prefix to strip from source names, e.g. /src")
	manifests := fsAll.String("manifests", "", "directory with the Kubernetes workloads (k8s)")
	if err := fsAll.Parse(args[1:]); err != nil {
		return err
	}
	paths := fsAll.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	ps, err := loadPolicies(paths)
	if err != nil {
		return err
	}
	if *root != "" {
		for _, p := range ps {
			if r, err := filepath.Rel(*root, p.Source); err == nil && !strings.HasPrefix(r, "..") {
				p.Source = r
			}
		}
	}
	switch args[0] {
	case "check":
		for _, p := range ps {
			fmt.Printf("ok  %-12s %s\n", p.Image, p.Source)
		}
		return nil
	case "compile":
		if *outDir == "" {
			fmt.Print(generateFalco(ps))
			return nil
		}
		j, _ := json.MarshalIndent(ps, "", "  ")
		if err := writeAtomic(filepath.Join(*outDir, policyBundle), j); err != nil {
			return err
		}
		if err := writeAtomic(filepath.Join(*outDir, falcoRulesFile), []byte(generateFalco(ps))); err != nil {
			return err
		}
		for _, p := range ps {
			fmt.Printf("compiled  %-12s %s\n", p.Image, p.Source)
		}
		fmt.Printf("wrote %s and %s to %s\n", falcoRulesFile, policyBundle, *outDir)
		return nil
	case "bundle": // for the ConfigMap of k8s/monitoring
		j, _ := json.MarshalIndent(ps, "", "  ")
		fmt.Println(string(j))
		return nil
	case "k8s":
		if *manifests == "" {
			return fmt.Errorf("policy k8s: -manifests is required")
		}
		y, err := generateK8s(*manifests, ps)
		if err != nil {
			return err
		}
		fmt.Print(y)
		return nil
	}
	return fmt.Errorf("unknown policy command %q (check | compile | bundle | k8s)", args[0])
}

func parseCIDR(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(s)
	return n, err
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readPolicyBundle loads the compiled bundle for `sentinel status` (nil if absent).
func readPolicyBundle(dir string) map[string]*Policy {
	b, err := os.ReadFile(filepath.Join(dir, policyBundle))
	if err != nil {
		return nil
	}
	var ps []*Policy
	if json.Unmarshal(b, &ps) != nil {
		return nil
	}
	m := map[string]*Policy{}
	for _, p := range ps {
		m[p.Image] = p
	}
	return m
}

// policyFor finds the policy of an image like ghcr.io/x/hardbase/nginx:tag.
func policyFor(m map[string]*Policy, image string) *Policy {
	return m[imageName(image)]
}

// imageName is the last part of an image reference, without tag and digest.
func imageName(image string) string {
	repo := image
	if i := strings.LastIndex(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return repo[strings.LastIndex(repo, "/")+1:]
}
