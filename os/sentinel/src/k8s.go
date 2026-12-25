package main

// `sentinel policy k8s`: writes the Kubernetes NetworkPolicies for the workloads in a directory of
// manifests, from the policy.yaml of the images they run. It also refuses manifests that do not
// match those policies. It only reads files; it never talks to a cluster.
//
// A workload is known by its label app.kubernetes.io/name, which is also what `connect: service:`
// in policy.yaml names. Keep it equal to the name of the Service.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	k8sNameLabel        = "app.kubernetes.io/name"
	k8sPublicAnnotation = "io.hardbase/public" // on the workload: accept traffic from anywhere
)

// ---- manifests: only the fields used ----

type k8sMeta struct {
	Name        string            `yaml:"name"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type k8sWorkload struct {
	Kind     string  `yaml:"kind"`
	Metadata k8sMeta `yaml:"metadata"`
	Spec     struct {
		Template struct {
			Metadata k8sMeta    `yaml:"metadata"`
			Spec     k8sPodSpec `yaml:"spec"`
		} `yaml:"template"`
		VolumeClaimTemplates []struct {
			Metadata k8sMeta `yaml:"metadata"`
		} `yaml:"volumeClaimTemplates"`
	} `yaml:"spec"`
}

type k8sPodSpec struct {
	Containers []struct {
		Name  string `yaml:"name"`
		Image string `yaml:"image"`
		Ports []struct {
			ContainerPort int    `yaml:"containerPort"`
			Protocol      string `yaml:"protocol"`
		} `yaml:"ports"`
		VolumeMounts []struct {
			Name      string `yaml:"name"`
			MountPath string `yaml:"mountPath"`
			ReadOnly  bool   `yaml:"readOnly"`
		} `yaml:"volumeMounts"`
	} `yaml:"containers"`
	Volumes []struct {
		Name      string    `yaml:"name"`
		ConfigMap yaml.Node `yaml:"configMap"`
		Secret    yaml.Node `yaml:"secret"`
		Projected yaml.Node `yaml:"projected"`
		Downward  yaml.Node `yaml:"downwardAPI"`
	} `yaml:"volumes"`
}

// k8sApp is a workload together with the policies of its containers.
type k8sApp struct {
	name     string
	public   bool
	policies []*Policy
}

func (a *k8sApp) listens() (out []string) {
	for _, p := range a.policies {
		out = append(out, p.Network.Listen...)
	}
	return out
}

var k8sWorkloadKinds = []string{"Deployment", "StatefulSet", "DaemonSet", "Job"}

// readK8sApps finds the workloads in the *.yaml files directly in dir and checks them against the policies.
func readK8sApps(dir string, policies []*Policy) ([]*k8sApp, error) {
	byImage := map[string]*Policy{}
	for _, p := range policies {
		byImage[p.Image] = p
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	apps := map[string]*k8sApp{}
	var errs []error
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var node yaml.Node
			if err := dec.Decode(&node); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			var head struct {
				Kind string `yaml:"kind"`
			}
			if node.Decode(&head) != nil {
				continue
			}
			if head.Kind == "Pod" || head.Kind == "CronJob" || head.Kind == "ReplicaSet" {
				errs = append(errs, fmt.Errorf("%s: kind %s is not supported (use %s)", f, head.Kind, strings.Join(k8sWorkloadKinds, ", ")))
			}
			if !slices.Contains(k8sWorkloadKinds, head.Kind) {
				continue
			}
			var w k8sWorkload
			if err := node.Decode(&w); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			app, err := newK8sApp(&w, byImage)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %s %s: %w", f, w.Kind, w.Metadata.Name, err))
				continue
			}
			if apps[app.name] != nil {
				errs = append(errs, fmt.Errorf("%s: two workloads have the label %s: %s", f, k8sNameLabel, app.name))
				continue
			}
			apps[app.name] = app
		}
	}
	var out []*k8sApp
	for _, a := range apps {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	if len(out) == 0 && len(errs) == 0 {
		return nil, fmt.Errorf("no workload in %s/*.yaml", dir)
	}
	return out, errors.Join(errs...)
}

func newK8sApp(w *k8sWorkload, byImage map[string]*Policy) (*k8sApp, error) {
	tpl := w.Spec.Template
	a := &k8sApp{name: tpl.Metadata.Labels[k8sNameLabel], public: w.Metadata.Annotations[k8sPublicAnnotation] == "true"}
	if a.name == "" {
		return nil, fmt.Errorf("the pod template needs the label %s", k8sNameLabel)
	}
	readOnly := map[string]bool{} // volume types that containers can never write to
	for _, v := range tpl.Spec.Volumes {
		readOnly[v.Name] = !v.ConfigMap.IsZero() || !v.Secret.IsZero() || !v.Projected.IsZero() || !v.Downward.IsZero()
	}
	var errs []error
	// Init containers are not covered: they share the pod's network, but may be official images
	for _, c := range tpl.Spec.Containers {
		p := policyFor(byImage, c.Image)
		if p == nil {
			errs = append(errs, fmt.Errorf("container %s: no policy.yaml for image %q", c.Name, c.Image))
			continue
		}
		a.policies = append(a.policies, p)
		for _, port := range c.Ports {
			proto := strings.ToLower(port.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			if want := (portSpec{port.ContainerPort, proto}); !hasPort(p.Network.Listen, want) {
				errs = append(errs, fmt.Errorf("container %s: containerPort %d/%s is not in network.listen of %s", c.Name, want.Port, want.Proto, p.Source))
			}
		}
		for _, m := range c.VolumeMounts {
			if m.ReadOnly || readOnly[m.Name] || strings.HasPrefix(m.MountPath, "/dev/") || writableMount(p.Writable, m.MountPath) {
				continue
			}
			errs = append(errs, fmt.Errorf("container %s: writable mount %s is not in writable of %s", c.Name, m.MountPath, p.Source))
		}
	}
	return a, errors.Join(errs...)
}

// writableMount accepts a mount inside a writable path, and one that holds a writable path (a
// volume at /var/lib/postgresql for the writable /var/lib/postgresql/data).
func writableMount(writable []string, mount string) bool {
	if pathCovered(writable, mount) {
		return true
	}
	return slices.ContainsFunc(writable, func(w string) bool { return pathCovered([]string{mount}, w) })
}

func hasPort(list []string, want portSpec) bool {
	return slices.ContainsFunc(list, func(s string) bool { p, err := parsePort(s); return err == nil && p == want })
}

// ---- NetworkPolicy ----

type npPort struct {
	Protocol string `yaml:"protocol"`
	Port     int    `yaml:"port"`
}

type npSelector struct {
	MatchLabels map[string]string `yaml:"matchLabels,omitempty"`
}

type npIPBlock struct {
	CIDR   string   `yaml:"cidr"`
	Except []string `yaml:"except,omitempty"`
}

type npPeer struct {
	NamespaceSelector *npSelector `yaml:"namespaceSelector,omitempty"`
	PodSelector       *npSelector `yaml:"podSelector,omitempty"`
	IPBlock           *npIPBlock  `yaml:"ipBlock,omitempty"`
}

// npRule without peers means "any address", without ports "any port".
type npRule struct {
	From  []npPeer `yaml:"from,omitempty"`
	To    []npPeer `yaml:"to,omitempty"`
	Ports []npPort `yaml:"ports,omitempty"`
}

type netPolicy struct {
	APIVersion string  `yaml:"apiVersion"`
	Kind       string  `yaml:"kind"`
	Metadata   k8sMeta `yaml:"metadata"`
	Spec       struct {
		PodSelector npSelector `yaml:"podSelector"`
		PolicyTypes []string   `yaml:"policyTypes"`
		Ingress     []npRule   `yaml:"ingress,omitempty"`
		Egress      []npRule   `yaml:"egress,omitempty"`
	} `yaml:"spec"`
	notes []string
}

func newNetPolicy(name string) *netPolicy {
	n := &netPolicy{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Metadata: k8sMeta{Name: name}}
	n.Spec.PolicyTypes = []string{"Ingress", "Egress"}
	return n
}

func appPeer(name string) npPeer {
	return npPeer{PodSelector: &npSelector{map[string]string{k8sNameLabel: name}}}
}

func npPorts(ports []string) (out []npPort) {
	for _, s := range ports {
		if p, err := parsePort(s); err == nil {
			if np := (npPort{strings.ToUpper(p.Proto), p.Port}); !slices.Contains(out, np) {
				out = append(out, np)
			}
		}
	}
	return out
}

// The cluster DNS. Service names and egress host names need it; other pods do not get it.
var k8sDNS = npRule{
	To: []npPeer{{
		NamespaceSelector: &npSelector{map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
		PodSelector:       &npSelector{map[string]string{"k8s-app": "kube-dns"}},
	}},
	Ports: []npPort{{"UDP", 53}, {"TCP", 53}},
}

// privateBlocks is the part of c (everything if invalid) that lies in private ranges: what `connect` covers.
func privateBlocks(c netip.Prefix) (out []npPeer) {
	for _, n := range privateNets {
		switch {
		case !c.IsValid() || (n.Overlaps(c) && c.Bits() <= n.Bits()):
			out = append(out, npPeer{IPBlock: &npIPBlock{CIDR: n.String()}})
		case n.Overlaps(c):
			out = append(out, npPeer{IPBlock: &npIPBlock{CIDR: c.String()}})
		}
	}
	return out
}

// publicBlock is c without the private ranges inside it: what `egress` covers.
func publicBlock(c netip.Prefix) npPeer {
	b := &npIPBlock{CIDR: c.String()}
	for _, n := range privateNets {
		if n.Overlaps(c) && n.Bits() > c.Bits() {
			b.Except = append(b.Except, n.String())
		}
	}
	return npPeer{IPBlock: b}
}

func k8sNetPolicies(apps []*k8sApp) ([]*netPolicy, error) {
	byName := map[string]*k8sApp{}
	pols := map[string]*netPolicy{}
	for _, a := range apps {
		byName[a.name] = a
		n := newNetPolicy(a.name)
		n.Spec.PodSelector = *appPeer(a.name).PodSelector
		pols[a.name] = n
		if a.public {
			if ports := npPorts(a.listens()); len(ports) > 0 {
				n.Spec.Ingress = append(n.Spec.Ingress, npRule{Ports: ports})
			}
		}
	}
	var errs []error
	for _, a := range apps {
		n := pols[a.name]
		dns := false
		for _, p := range a.policies {
			for _, pe := range p.Network.Connect {
				r := npRule{Ports: npPorts(pe.Ports)}
				if pe.Service == "" {
					var c netip.Prefix
					if pe.CIDR != "" {
						c = netip.MustParsePrefix(pe.CIDR).Masked()
					}
					if r.To = privateBlocks(c); len(r.To) == 0 {
						n.notes = append(n.notes, "connect "+peerString(pe)+": not a private range, ignored; list it under egress")
						continue
					}
					n.Spec.Egress = append(n.Spec.Egress, r)
					continue
				}
				dns = true
				r.To = []npPeer{appPeer(pe.Service)}
				n.Spec.Egress = append(n.Spec.Egress, r)
				to := byName[pe.Service]
				if to == nil {
					n.notes = append(n.notes, "connect "+pe.Service+": no such workload in these manifests")
					continue
				}
				in := npRule{From: []npPeer{appPeer(a.name)}, Ports: r.Ports}
				if len(in.Ports) == 0 {
					in.Ports = npPorts(to.listens())
				}
				for _, s := range pe.Ports {
					if ps, err := parsePort(s); err == nil && !hasPort(to.listens(), ps) {
						errs = append(errs, fmt.Errorf("%s connects to %s on %s, which %s does not listen on", a.name, pe.Service, s, pe.Service))
					}
				}
				if len(in.Ports) > 0 { // a rule without ports would open all of them
					pols[to.name].Spec.Ingress = append(pols[to.name].Spec.Ingress, in)
				}
			}
			for _, pe := range p.Network.Egress {
				r := npRule{Ports: npPorts(pe.Ports)}
				if pe.Host != "" {
					dns = true
					n.notes = append(n.notes, "egress "+pe.Host+": a NetworkPolicy cannot name hosts; the addresses below are wider than policy.yaml")
				}
				if pe.CIDR != "" {
					c := netip.MustParsePrefix(pe.CIDR).Masked()
					if insidePrivate(c) {
						n.notes = append(n.notes, "egress "+pe.CIDR+": private range, ignored; list it under connect")
						continue
					}
					r.To = []npPeer{publicBlock(c)}
				} else {
					r.To = []npPeer{publicBlock(netip.MustParsePrefix("0.0.0.0/0")), publicBlock(netip.MustParsePrefix("::/0"))}
				}
				n.Spec.Egress = append(n.Spec.Egress, r)
			}
		}
		if dns {
			n.Spec.Egress = append(n.Spec.Egress, k8sDNS)
		}
	}
	// Everything not listed below is refused, also for pods that have no policy of their own
	out := []*netPolicy{newNetPolicy("default-deny")}
	for _, a := range apps {
		out = append(out, pols[a.name])
	}
	return out, errors.Join(errs...)
}

// generateK8s returns the NetworkPolicies for the workloads in dir as YAML.
func generateK8s(dir string, policies []*Policy) (string, error) {
	apps, err := readK8sApps(dir, policies)
	if err != nil {
		return "", err
	}
	nps, err := k8sNetPolicies(apps)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# GENERATED by `make k8s-policy` from services/*/policy.yaml and the workloads in this directory. Do not edit.\n")
	for _, n := range nps {
		b.WriteString("---\n")
		for _, s := range n.notes {
			b.WriteString("# NOTE: " + s + "\n")
		}
		enc := yaml.NewEncoder(&b)
		enc.SetIndent(2)
		if err := enc.Encode(n); err != nil {
			return "", err
		}
		enc.Close()
	}
	return b.String(), nil
}
