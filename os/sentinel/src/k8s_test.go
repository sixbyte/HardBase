package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func k8sPolicy(t *testing.T, y string) *Policy {
	t.Helper()
	var p Policy
	if err := yaml.Unmarshal([]byte(y), &p); err != nil {
		t.Fatal(err)
	}
	p.Source = p.Image + "/policy.yaml"
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	return &p
}

// deployment returns a manifest; extra is added to the container.
func deployment(name, image, annotations, extra string) string {
	return "---\nkind: Deployment\nmetadata: {name: " + name + ", annotations: {" + annotations + "}}\n" +
		"spec:\n  template:\n    metadata: {labels: {app.kubernetes.io/name: " + name + "}}\n" +
		"    spec:\n      containers:\n        - {name: c, image: " + image + extra + "}\n" +
		"      volumes: [{name: conf, configMap: {name: x}}, {name: tmp, emptyDir: {}}]\n"
}

func generate(t *testing.T, manifests string, ps ...*Policy) (map[string]string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apps.yaml"), []byte("kind: Service\nmetadata: {name: ignored}\n"+manifests), 0o600); err != nil {
		t.Fatal(err)
	}
	y, err := generateK8s(dir, ps)
	out := map[string]string{}
	for _, doc := range strings.Split(y, "---\n")[1:] {
		var n netPolicy
		if err := yaml.Unmarshal([]byte(doc), &n); err != nil {
			t.Fatalf("not YAML: %v\n%s", err, doc)
		}
		out[n.Metadata.Name] = doc
	}
	return out, err
}

const (
	frontPolicy = "image: front\nexecutables: [/f]\nwritable: [/tmp]\nnetwork: {listen: [8080/tcp], connect: [{service: back, ports: [9000/tcp]}], egress: []}"
	backPolicy  = "image: back-image\nexecutables: [/b]\nwritable: [/tmp, /var/lib/x/data]\nnetwork: {listen: [9000/tcp, 9001/udp], connect: [], egress: []}"
)

func TestK8sNetworkPolicies(t *testing.T) {
	got, err := generate(t,
		deployment("front", "ghcr.io/o/hardbase/front:1", `io.hardbase/public: "true"`, "")+deployment("back", "hardbase/back-image", "", ""),
		k8sPolicy(t, frontPolicy), k8sPolicy(t, backPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if d := got["default-deny"]; !strings.Contains(d, "podSelector: {}") || strings.Contains(d, "ingress:") || strings.Contains(d, "egress:") {
		t.Errorf("default-deny must select every pod and allow nothing:\n%s", d)
	}
	var front, back netPolicy
	yaml.Unmarshal([]byte(got["front"]), &front)
	yaml.Unmarshal([]byte(got["back"]), &back)
	if in := front.Spec.Ingress; len(in) != 1 || in[0].From != nil || len(in[0].Ports) != 1 || in[0].Ports[0].Port != 8080 {
		t.Errorf("a public workload accepts everyone, on its listen ports only: %+v", in)
	}
	if e := front.Spec.Egress; len(e) != 2 || e[0].To[0].PodSelector.MatchLabels[k8sNameLabel] != "back" || e[1].Ports[0].Port != 53 {
		t.Errorf("front may reach back and the cluster DNS: %+v", e)
	}
	if in := back.Spec.Ingress; len(in) != 1 || len(in[0].From) != 1 || in[0].From[0].PodSelector.MatchLabels[k8sNameLabel] != "front" ||
		len(in[0].Ports) != 1 || in[0].Ports[0] != (npPort{"TCP", 9000}) {
		t.Errorf("back accepts front on 9000/tcp only: %+v", in)
	}
	if len(back.Spec.Egress) != 0 {
		t.Errorf("back connects to nothing: %+v", back.Spec.Egress)
	}
}

func TestK8sAddresses(t *testing.T) {
	p := k8sPolicy(t, `image: a
executables: [/a]
network:
  listen: []
  connect: [{cidr: 10.1.0.0/16, ports: [443/tcp]}, {cidr: 8.8.8.0/24}, {ports: [514/udp]}]
  egress: [{host: api.example.com, ports: [443/tcp]}, {cidr: 192.168.1.0/24}, {cidr: 198.51.100.0/24, ports: [25/tcp]}]`)
	got, err := generate(t, deployment("a", "hardbase/a", "", ""), p)
	if err != nil {
		t.Fatal(err)
	}
	var n netPolicy
	yaml.Unmarshal([]byte(got["a"]), &n)
	var cidrs []string
	for _, r := range n.Spec.Egress {
		if len(r.To) == 0 {
			t.Fatalf("a rule without addresses allows every address: %+v", r)
		}
		for _, to := range r.To {
			if to.IPBlock != nil {
				cidrs = append(cidrs, to.IPBlock.CIDR+"!"+strings.Join(to.IPBlock.Except, "!"))
			}
		}
	}
	want := "10.1.0.0/16! 10.0.0.0/8! 172.16.0.0/12! 192.168.0.0/16! fc00::/7! fe80::/10! " +
		"0.0.0.0/0!10.0.0.0/8!172.16.0.0/12!192.168.0.0/16 ::/0!fc00::/7!fe80::/10 198.51.100.0/24!"
	if s := strings.Join(cidrs, " "); s != want {
		t.Errorf("addresses\n got %s\nwant %s", s, want)
	}
	for _, note := range []string{"NOTE: egress api.example.com", "NOTE: connect 8.8.8.0/24", "NOTE: egress 192.168.1.0/24"} {
		if !strings.Contains(got["a"], note) {
			t.Errorf("missing %q in\n%s", note, got["a"])
		}
	}
}

func TestK8sManifestsMatchPolicy(t *testing.T) {
	front, back := k8sPolicy(t, frontPolicy), k8sPolicy(t, backPolicy)
	b := func(extra string) string { return deployment("back", "hardbase/back-image", "", extra) }
	for name, c := range map[string]struct{ manifest, want string }{
		"mounts that fit":      {b(", volumeMounts: [{name: tmp, mountPath: /tmp}, {name: tmp, mountPath: /var/lib/x}, {name: tmp, mountPath: /dev/shm}, {name: conf, mountPath: /etc/x}]"), ""},
		"unlisted mount":       {b(", volumeMounts: [{name: tmp, mountPath: /srv}]"), "writable mount /srv"},
		"unlisted port":        {b(", ports: [{containerPort: 9001}]"), "containerPort 9001/tcp"},
		"listed port":          {b(", ports: [{containerPort: 9001, protocol: UDP}]"), ""},
		"no policy":            {deployment("x", "nginx:stable", "", ""), "no policy.yaml"},
		"name used twice":      {b("") + b(""), "two workloads"},
		"unsupported kind":     {"---\nkind: CronJob\nmetadata: {name: x}\n", "kind CronJob is not supported"},
		"nothing to protect":   {"", "no workload"},
		"target does not hear": {deployment("front", "hardbase/front", "", "") + deployment("back", "hardbase/front", "", ""), "does not listen on"},
	} {
		_, err := generate(t, c.manifest, front, back)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}
