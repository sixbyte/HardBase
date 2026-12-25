package main

// What to do when a service leaves its policy (`on_violation` in policy.yaml), and the plan the
// enforcer loads into the kernel. This file has no kernel access, so it is unit-tested.

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Kinds of violation, as named in policy.yaml.
const (
	kindExec    = "exec"
	kindFile    = "file"
	kindNetwork = "network"
)

const (
	actionBlock = "block" // log, notify and refuse
	actionAllow = "allow" // log, notify and let it happen
)

// Response to one kind of violation. The defaults are block and notify; the log is always written.
type Response struct {
	Action string `yaml:"action" json:"action"`
	Notify *bool  `yaml:"notify" json:"notify"`
}

type OnViolation struct {
	Exec    Response `yaml:"exec" json:"exec"`
	File    Response `yaml:"file" json:"file"`
	Network Response `yaml:"network" json:"network"`
}

func (r Response) blocks() bool   { return r.Action != actionAllow }
func (r Response) notifies() bool { return r.Notify == nil || *r.Notify }
func (r Response) String() string {
	s := "log and block"
	if !r.blocks() {
		s = "log and allow"
	}
	if r.notifies() {
		return s + ", notify"
	}
	return s + ", no notification"
}

func (o *OnViolation) of(kind string) Response {
	switch kind {
	case kindExec:
		return o.Exec
	case kindFile:
		return o.File
	}
	return o.Network
}

// setDefaults fills in what the file left out, so that the compiled bundle is explicit.
func (o *OnViolation) setDefaults() error {
	for kind, r := range map[string]*Response{kindExec: &o.Exec, kindFile: &o.File, kindNetwork: &o.Network} {
		switch r.Action {
		case "":
			r.Action = actionBlock
		case actionBlock, actionAllow:
		default:
			return fmt.Errorf("on_violation.%s.action: %q (want block or allow)", kind, r.Action)
		}
		if r.Notify == nil {
			t := true
			r.Notify = &t
		}
	}
	return nil
}

// ---- plan ----

type pathRule struct {
	Kind string // kindExec | kindFile
	Path string
}

type listenRule struct {
	Port  uint16
	Proto uint8
}

// destRule is one entry of the kernel's longest-prefix table. Port and Proto 0 mean any;
// Proto 255 marks "this address is allowed on some port".
type destRule struct {
	Proto  uint8
	Port   uint16
	Prefix netip.Prefix // always IPv6; IPv4 is mapped to ::ffff:0:0/96
}

const (
	protoTCP     = 6
	protoUDP     = 17
	protoAnyPort = 255
	maxPolicyLen = 126 // KEY_PATH in enforce.bpf.c, minus the terminator
)

type plan struct {
	Paths   map[pathRule]bool
	Listens map[listenRule]bool
	Dests   map[destRule]bool // true = allowed, false = a hole in a wider allowed range
	Notes   []string          // entries that cannot be enforced
}

// Same ranges as hardbase_private_dest in hardbase_rules.yaml
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range privateNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func insidePrivate(c netip.Prefix) bool {
	for _, n := range privateNets {
		if n.Overlaps(c) && c.Bits() >= n.Bits() {
			return true
		}
	}
	return false
}

func mapped(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4() {
		return netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), p.Bits()+96)
	}
	return p
}

// buildPlan translates a policy for a container whose root directory is visible at root.
// resolve returns the current addresses of an egress host name.
func buildPlan(p *Policy, root string, resolve func(string) []netip.Addr) *plan {
	pl := &plan{Paths: map[pathRule]bool{}, Listens: map[listenRule]bool{}, Dests: map[destRule]bool{}}
	addPath := func(kind, path string) {
		path = resolveIn(root, path)
		if len(path) > maxPolicyLen {
			pl.Notes = append(pl.Notes, path+": longer than 126 characters")
			return
		}
		pl.Paths[pathRule{kind, path}] = true
	}
	for _, e := range p.Executables {
		if !strings.ContainsAny(e, "*?[") {
			addPath(kindExec, e)
			continue
		}
		// The root filesystem is read-only, so the files a pattern matches do not change
		m, _ := filepath.Glob(filepath.Join(root, e))
		for _, f := range m {
			if st, err := os.Lstat(f); err == nil && !st.IsDir() {
				addPath(kindExec, "/"+strings.TrimPrefix(strings.TrimPrefix(f, root), "/"))
			}
		}
	}
	for _, w := range p.Writable {
		if strings.ContainsAny(w, "*?[") {
			pl.Notes = append(pl.Notes, w+": patterns are not supported in writable")
			continue
		}
		addPath(kindFile, strings.TrimSuffix(w, "/"))
	}
	for _, l := range p.Network.Listen {
		if ps, err := parsePort(l); err == nil {
			pl.Listens[listenRule{uint16(ps.Port), protoNum(ps.Proto)}] = true
		}
	}
	allow := func(pfx netip.Prefix, ports []string) {
		pfx = mapped(pfx)
		set := []destRule{{0, 0, pfx}}
		if len(ports) > 0 {
			set = nil
			for _, s := range ports {
				if ps, err := parsePort(s); err == nil {
					set = append(set, destRule{protoNum(ps.Proto), uint16(ps.Port), pfx})
				}
			}
		}
		for _, r := range append(set, destRule{protoAnyPort, 0, pfx}) {
			pl.Dests[r] = true
		}
	}
	// connect covers private addresses only, egress public ones only
	for _, pe := range p.Network.Connect {
		if pe.CIDR == "" {
			for _, n := range privateNets {
				allow(n, pe.Ports)
			}
			continue
		}
		c := netip.MustParsePrefix(pe.CIDR).Masked()
		for _, n := range privateNets {
			if n.Overlaps(c) {
				if c.Bits() > n.Bits() {
					allow(c, pe.Ports)
				} else {
					allow(n, pe.Ports)
				}
			}
		}
	}
	var wide []destRule
	for _, pe := range p.Network.Egress {
		var pfx []netip.Prefix
		switch {
		case pe.Host != "" && strings.Contains(pe.Host, "*"):
			pl.Notes = append(pl.Notes, pe.Host+": wildcard names cannot be enforced; use cidr")
		case pe.Host != "":
			for _, a := range resolve(pe.Host) {
				if a = a.Unmap(); isPrivate(a) {
					continue
				}
				if pe.CIDR == "" || netip.MustParsePrefix(pe.CIDR).Contains(a) {
					pfx = append(pfx, netip.PrefixFrom(a, a.BitLen()))
				}
			}
		case pe.CIDR != "":
			pfx = []netip.Prefix{netip.MustParsePrefix(pe.CIDR).Masked()}
		default:
			pfx = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		}
		for _, c := range pfx {
			if insidePrivate(c) {
				pl.Notes = append(pl.Notes, c.String()+": private range in egress is ignored; list it under connect")
				continue
			}
			allow(c, pe.Ports)
			for _, n := range privateNets {
				if n.Overlaps(c) && n.Bits() > c.Bits() {
					ports := pe.Ports
					if len(ports) == 0 {
						wide = append(wide, destRule{0, 0, mapped(n)})
					}
					for _, s := range ports {
						if ps, err := parsePort(s); err == nil {
							wide = append(wide, destRule{protoNum(ps.Proto), uint16(ps.Port), mapped(n)})
						}
					}
					wide = append(wide, destRule{protoAnyPort, 0, mapped(n)})
				}
			}
		}
	}
	for _, h := range wide { // holes never remove something connect allows
		if _, ok := pl.Dests[h]; !ok {
			pl.Dests[h] = false
		}
	}
	sort.Strings(pl.Notes)
	return pl
}

// allowDNS opens the cluster's DNS server. On Docker the DNS server is a loopback address, which is never checked.
func (pl *plan) allowDNS(a netip.Addr) {
	pfx := mapped(netip.PrefixFrom(a, a.BitLen()))
	for _, r := range []destRule{{protoUDP, 53, pfx}, {protoTCP, 53, pfx}, {protoAnyPort, 0, pfx}} {
		pl.Dests[r] = true
	}
}

func nameservers(resolvConf string) (out []netip.Addr) {
	for _, l := range strings.Split(resolvConf, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

func protoNum(s string) uint8 {
	if s == "udp" {
		return protoUDP
	}
	return protoTCP
}

// resolveIn follows symbolic links in path as a process whose root directory is root would
// (/var/run -> /run), because the kernel reports the final path. Parts that do not exist are kept.
func resolveIn(root, path string) string {
	rest := strings.Split(strings.Trim(path, "/"), "/")
	cur := "/"
	for links := 0; len(rest) > 0; {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		if t, err := os.Readlink(filepath.Join(root, next)); err == nil && links < 40 {
			links++
			if strings.HasPrefix(t, "/") {
				cur = "/"
			}
			rest = append(strings.Split(strings.Trim(t, "/"), "/"), rest...)
			continue
		}
		cur = next
	}
	return cur
}

// ---- notification setting for alerts that come through Falco ----

// falcoKind maps a HardBase Falco rule to the on_violation entry that governs it ("" = always notify).
func falcoKind(rule string, tags []string) string {
	has := map[string]bool{}
	for _, t := range tags {
		has[t] = true
	}
	switch rule {
	case "HardBase Failed Exec", "HardBase Fileless Or Tmp Execution":
		return kindExec
	case "HardBase Denied Write":
		return kindFile
	}
	if !has["hardbase"] || !has["policy"] {
		return ""
	}
	switch {
	case has["process"]:
		return kindExec
	case has["filesystem"]:
		return kindFile
	case has["network"]:
		return kindNetwork
	}
	return ""
}

func addrString(b [16]byte) string { return netip.AddrFrom16(b).Unmap().String() }

func hostPort(addr string, port uint16) string { return net.JoinHostPort(addr, fmt.Sprint(port)) }
