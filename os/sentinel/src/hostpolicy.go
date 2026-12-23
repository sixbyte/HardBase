package main

// Host policy: which processes on the server itself (outside containers) may open
// connections, and to where. Written as policies/host.yaml and compiled into Falco
// rules together with the service policies.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

type HostPolicy struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Egress: connections from host processes to public addresses.
	Egress []HostPeer `yaml:"egress" json:"egress"`
	// Connect: connections to private addresses. Omit to leave private traffic unchecked.
	Connect []HostPeer `yaml:"connect" json:"connect"`
	// Priority of the Falco alerts (default WARNING: hosts change more often than images).
	Priority string `yaml:"priority" json:"priority"`
	Source   string `yaml:"-" json:"source"`
}

type HostPeer struct {
	Processes []string `yaml:"processes,omitempty" json:"processes,omitempty"` // process names (proc.name); globs allowed
	Peer      `yaml:",inline"`
}

var procRe = regexp.MustCompile(`^[A-Za-z0-9._*?+:-]{1,64}$`)

func loadHostPolicy(path string) (*HostPolicy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h HostPolicy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&h); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	h.Source = path
	var errs []string
	if h.Priority == "" {
		h.Priority = "WARNING"
	}
	h.Priority = strings.ToUpper(h.Priority)
	switch h.Priority {
	case "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL":
	default:
		errs = append(errs, fmt.Sprintf("priority: %q (want CRITICAL, ERROR, WARNING, NOTICE or INFORMATIONAL)", h.Priority))
	}
	check := func(kind string, peers []HostPeer) {
		for i, pe := range peers {
			for _, p := range pe.Processes {
				if !procRe.MatchString(p) {
					errs = append(errs, fmt.Sprintf("%s[%d].processes: invalid name %q", kind, i, p))
				}
			}
			if pe.Service != "" {
				errs = append(errs, fmt.Sprintf("%s[%d]: service is for container policies", kind, i))
			}
			if pe.Host != "" && !hostRe.MatchString(pe.Host) {
				errs = append(errs, fmt.Sprintf("%s[%d].host: invalid name %q", kind, i, pe.Host))
			}
			if pe.CIDR != "" {
				if _, err := parseCIDR(pe.CIDR); err != nil {
					errs = append(errs, fmt.Sprintf("%s[%d].cidr: %v", kind, i, err))
				}
			}
			for _, po := range pe.Ports {
				if _, err := parsePort(po); err != nil {
					errs = append(errs, fmt.Sprintf("%s[%d].ports: %v", kind, i, err))
				}
			}
			if len(pe.Processes) == 0 && pe.Host == "" && pe.CIDR == "" && len(pe.Ports) == 0 {
				errs = append(errs, fmt.Sprintf("%s[%d]: give at least one of processes, host, cidr, ports", kind, i))
			}
		}
	}
	check("egress", h.Egress)
	check("connect", h.Connect)
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s:\n  %s", path, strings.Join(errs, "\n  "))
	}
	return &h, nil
}

func hostPeerCond(pe HostPeer) string {
	var c []string
	if len(pe.Processes) > 0 {
		var exact, globs []string
		for _, p := range pe.Processes {
			if strings.ContainsAny(p, "*?") {
				globs = append(globs, "proc.name glob "+q(p))
			} else {
				exact = append(exact, q(p))
			}
		}
		if len(exact) > 0 {
			globs = append(globs, "proc.name in ("+strings.Join(exact, ", ")+")")
		}
		c = append(c, anyOf(globs))
	}
	if p := peerCond(pe.Peer); p != "always_true" {
		c = append(c, p)
	}
	if len(c) == 0 {
		return "always_true"
	}
	return "(" + strings.Join(c, " and ") + ")"
}

func generateHostFalco(h *HostPolicy) string {
	if h == nil || !h.Enabled {
		return "\n# ---- host: policies/host.yaml not enabled ----\n"
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	fields := "proc=%proc.name exe=%proc.exepath cmdline=%proc.cmdline user=%user.name"
	var eg []string
	for _, pe := range h.Egress {
		eg = append(eg, hostPeerCond(pe))
	}
	w("\n# ---- host (%s) ----\n", h.Source)
	w("- rule: HardBase Host Unexpected Egress\n")
	w("  desc: A process on the server itself connected to a public address that %s does not allow\n", h.Source)
	w("  condition: hardbase_conn and container.id = host and not hardbase_private_dest and not %s\n", anyOf(eg))
	w("  output: Unexpected outbound connection from the host (dest=%%fd.rip:%%fd.rport name=%%fd.rip.name proto=%%fd.l4proto %s)\n", fields)
	w("  priority: %s\n  tags: [hardbase, policy, host, network, mitre_exfiltration]\n", h.Priority)
	if h.Connect != nil {
		var co []string
		for _, pe := range h.Connect {
			co = append(co, hostPeerCond(pe))
		}
		w("\n- rule: HardBase Host Unexpected Internal Connection\n")
		w("  desc: A process on the server itself connected to a private address that %s does not allow\n", h.Source)
		w("  condition: hardbase_conn and container.id = host and hardbase_private_dest and not %s\n", anyOf(co))
		w("  output: Unexpected internal connection from the host (dest=%%fd.rip:%%fd.rport proto=%%fd.l4proto %s)\n", fields)
		w("  priority: %s\n  tags: [hardbase, policy, host, network, mitre_lateral_movement]\n", h.Priority)
	}
	return b.String()
}

const hostBundle = "host.json"

func writeHostBundle(dir string, h *HostPolicy) error {
	if h == nil {
		h = &HostPolicy{}
	}
	j, _ := json.MarshalIndent(h, "", "  ")
	return writeAtomic(filepath.Join(dir, hostBundle), j)
}

func readHostBundle(dir string) *HostPolicy {
	b, err := os.ReadFile(filepath.Join(dir, hostBundle))
	if err != nil {
		return nil
	}
	var h HostPolicy
	if json.Unmarshal(b, &h) != nil {
		return nil
	}
	return &h
}

func hostSummary(h *HostPolicy) string {
	if h == nil || !h.Enabled {
		return "not monitored (enable in policies/host.yaml)"
	}
	var procs []string
	for _, pe := range h.Egress {
		if len(pe.Processes) > 0 {
			procs = append(procs, strings.Join(pe.Processes, ","))
		} else {
			procs = append(procs, peerString(pe.Peer))
		}
	}
	s := fmt.Sprintf("internet connections reported (%s) unless from: %s", strings.ToLower(h.Priority), orDash(strings.Join(procs, "; "), "none"))
	if h.Connect != nil {
		s += "; private connections checked too"
	}
	return s
}
