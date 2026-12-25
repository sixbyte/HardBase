package main

// Kubernetes as the source of container information, in place of Docker (docker.go). It lists and
// watches the pods of its own node through the API server, and finds their processes in the node's
// cgroup tree. It needs no access to the container runtime, only a role that may read pods.
//
// The API knows a container has started when the kubelet reports it, about a second later.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	kubeCredentials = "/var/run/secrets/kubernetes.io/serviceaccount"
	kubeWatchFor    = 5 * time.Minute // then the API server ends the watch and we start a new one
	kubeCapsNote    = "io.hardbase/allow-caps"
)

// ---- pods: only the fields used. Environment variables, which may hold secrets, are never decoded ----

type podSecurity struct {
	Privileged               *bool  `json:"privileged"`
	AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool  `json:"readOnlyRootFilesystem"`
	RunAsUser                *int64 `json:"runAsUser"`
	SeccompProfile           *struct {
		Type string `json:"type"`
	} `json:"seccompProfile"`
	AppArmorProfile *struct {
		Type string `json:"type"`
	} `json:"appArmorProfile"`
	Capabilities struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
}

type podContainer struct {
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	Command []string `json:"command"`
	Args    []string `json:"args"`
	Ports   []struct {
		ContainerPort int    `json:"containerPort"`
		HostPort      int    `json:"hostPort"`
		Protocol      string `json:"protocol"`
	} `json:"ports"`
	VolumeMounts []struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		ReadOnly  bool   `json:"readOnly"`
	} `json:"volumeMounts"`
	SecurityContext podSecurity `json:"securityContext"`
	Resources       struct {
		Limits map[string]string `json:"limits"`
	} `json:"resources"`
}

type podVolume struct {
	Name     string `json:"name"`
	HostPath *struct {
		Path string `json:"path"`
	} `json:"hostPath"`
	EmptyDir *struct {
		Medium    string `json:"medium"`
		SizeLimit string `json:"sizeLimit"`
	} `json:"emptyDir"`
	PVC *struct {
		ClaimName string `json:"claimName"`
	} `json:"persistentVolumeClaim"`
	ConfigMap   *struct{} `json:"configMap"`
	Secret      *struct{} `json:"secret"`
	Projected   *struct{} `json:"projected"`
	DownwardAPI *struct{} `json:"downwardAPI"`
}

type podTerminated struct {
	ContainerID string `json:"containerID"`
	ExitCode    int    `json:"exitCode"`
	Reason      string `json:"reason"`
}

type podContainerStatus struct {
	Name        string `json:"name"`
	ContainerID string `json:"containerID"`
	Ready       bool   `json:"ready"`
	State       struct {
		Running    *struct{}      `json:"running"`
		Terminated *podTerminated `json:"terminated"`
	} `json:"state"`
	LastState struct {
		Terminated *podTerminated `json:"terminated"`
	} `json:"lastState"`
}

type pod struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		HostNetwork         bool           `json:"hostNetwork"`
		HostPID             bool           `json:"hostPID"`
		HostIPC             bool           `json:"hostIPC"`
		SecurityContext     podSecurity    `json:"securityContext"`
		InitContainers      []podContainer `json:"initContainers"`
		Containers          []podContainer `json:"containers"`
		EphemeralContainers []podContainer `json:"ephemeralContainers"`
		Volumes             []podVolume    `json:"volumes"`
	} `json:"spec"`
	Status struct {
		InitContainerStatuses      []podContainerStatus `json:"initContainerStatuses"`
		ContainerStatuses          []podContainerStatus `json:"containerStatuses"`
		EphemeralContainerStatuses []podContainerStatus `json:"ephemeralContainerStatuses"`
	} `json:"status"`
}

// podRef is what identifies a container on Kubernetes.
type podRef struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
	App       string `json:"app,omitempty"` // label app.kubernetes.io/name
	Ephemeral bool   `json:"ephemeral,omitempty"`
	// The pod also runs the enforcer
	WithEnforcer bool `json:"with_enforcer,omitempty"`
}

// ---- client ----

type kubeContainer struct {
	pod   string // uid
	info  *containerInfo
	ready bool
	dir   string // its cgroup, once found
}

// KubeClient follows the pods of one node. Like DockerClient it has no method that changes anything.
type KubeClient struct {
	base, node, credentials, cgroups string

	mu      sync.Mutex
	client  *http.Client
	version string // resourceVersion to watch from, "" = list first
	synced  bool   // the first list is done: from then on differences are news
	pending []dockerEvent
	running map[string]*kubeContainer
	ended   map[string]string // container id -> pod uid: its end was reported
}

func newKubeClient() (*KubeClient, error) {
	host, port, node := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"), os.Getenv("NODE_NAME")
	if host == "" || node == "" {
		return nil, errors.New("-platform kubernetes needs to run in a pod, with NODE_NAME set to spec.nodeName")
	}
	ca, err := os.ReadFile(filepath.Join(kubeCredentials, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in " + kubeCredentials + "/ca.crt")
	}
	return &KubeClient{base: "https://" + net.JoinHostPort(host, orDash(port, "443")), node: node, credentials: kubeCredentials,
		cgroups: envOr("HARDBASE_HOST_CGROUP", "/host/cgroup"),
		client: &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			ResponseHeaderTimeout: 15 * time.Second, TLSHandshakeTimeout: 10 * time.Second}},
		running: map[string]*kubeContainer{}, ended: map[string]string{}}, nil
}

func (c *KubeClient) kind() string  { return "kubernetes" }
func (c *KubeClient) title() string { return "the Kubernetes API" }

func (c *KubeClient) cgroupMount() string { return c.cgroups }

func (c *KubeClient) networks(context.Context) ([]networkInfo, error) { return nil, nil }

func (c *KubeClient) get(ctx context.Context, q url.Values) (*http.Response, error) {
	q.Set("fieldSelector", "spec.nodeName="+c.node)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/pods?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	token, err := os.ReadFile(filepath.Join(c.credentials, "token")) // Kubernetes renews it
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		if resp.StatusCode == http.StatusGone {
			return nil, errKubeGone
		}
		return nil, fmt.Errorf("list pods: status %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

var errKubeGone = errors.New("the API server no longer has the changes since the last list")

// list reads every pod of the node, and keeps what changed since the last time for events.
func (c *KubeClient) list(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.get(ctx, url.Values{})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var l struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []pod `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&l); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var evs []dockerEvent
	uids := map[string]bool{}
	for i := range l.Items {
		uids[l.Items[i].Metadata.UID] = true
		evs = append(evs, c.update(&l.Items[i])...)
	}
	for _, k := range c.running {
		if !uids[k.pod] {
			evs = append(evs, c.deleted(k.pod)...)
		}
	}
	for id, uid := range c.ended {
		if !uids[uid] {
			delete(c.ended, id)
		}
	}
	c.version = l.Metadata.ResourceVersion
	if c.synced {
		c.pending = append(c.pending, evs...)
	}
	c.synced = true
	return nil
}

// update compares a pod with what is known and returns the differences as events. The caller holds c.mu.
func (c *KubeClient) update(p *pod) (evs []dockerEvent) {
	end := func(id string, t *podTerminated) {
		k := c.running[id]
		delete(c.running, id)
		c.ended[id] = p.Metadata.UID
		if t.Reason == "OOMKilled" {
			evs = append(evs, kubeEvent("oom", k.info))
		}
		ev := kubeEvent("die", k.info)
		ev.Actor.Attributes["exitCode"] = strconv.Itoa(t.ExitCode)
		evs = append(evs, ev)
		if p.Metadata.DeletionTimestamp != "" {
			evs = append(evs, kubeEvent("stop", k.info))
		}
	}
	start := func(id string, s *podContainerStatus) {
		if ci := p.container(id, s.Name); ci != nil {
			c.running[id] = &kubeContainer{pod: p.Metadata.UID, info: ci, ready: s.Ready}
			evs = append(evs, kubeEvent("start", ci))
		}
	}
	for _, s := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses) {
		for _, t := range []*podTerminated{s.LastState.Terminated, s.State.Terminated} {
			if t == nil {
				continue
			}
			id := bareID(t.ContainerID)
			if _, done := c.ended[id]; id == "" || done {
				continue
			}
			if c.running[id] == nil { // started and ended between two updates
				start(id, &s)
			}
			if c.running[id] != nil {
				end(id, t)
			}
		}
		id := bareID(s.ContainerID)
		if s.State.Running == nil || id == "" {
			continue
		}
		k := c.running[id]
		if k == nil {
			for old, o := range c.running { // its end was missed
				if o.pod == p.Metadata.UID && o.info.Kube.Container == s.Name {
					delete(c.running, old)
					evs = append(evs, kubeEvent("stop", o.info))
				}
			}
			start(id, &s)
			continue
		}
		if k.ready && !s.Ready && p.Metadata.DeletionTimestamp == "" {
			evs = append(evs, kubeEvent("health_status: unhealthy", k.info))
		}
		k.ready = s.Ready
	}
	return evs
}

// deleted ends the containers of a pod that is gone. The caller holds c.mu.
func (c *KubeClient) deleted(uid string) (evs []dockerEvent) {
	for id, k := range c.running {
		if k.pod == uid {
			delete(c.running, id)
			evs = append(evs, kubeEvent("stop", k.info))
		}
	}
	for id, u := range c.ended {
		if u == uid {
			delete(c.ended, id)
		}
	}
	return evs
}

func kubeEvent(action string, ci *containerInfo) dockerEvent {
	ev := dockerEvent{Type: "container", Action: action}
	ev.Actor.ID = ci.ID
	ev.Actor.Attributes = map[string]string{"name": ci.Name, "image": ci.Config.Image, "namespace": ci.Kube.Namespace,
		"pod": ci.Kube.Pod, "app": ci.Kube.App}
	if ci.Kube.Ephemeral {
		ev.Actor.Attributes["ephemeral"] = "true"
	}
	return ev
}

// bareID removes the runtime from "containerd://<id>".
func bareID(id string) string { return id[strings.LastIndex(id, "/")+1:] }

// events follows the pods until the API cannot be read. A new watch every few minutes is normal.
func (c *KubeClient) events(ctx context.Context, _ string, handle func(dockerEvent)) (string, error) {
	for ctx.Err() == nil {
		c.mu.Lock()
		from, evs := c.version, c.pending
		c.pending = nil
		c.mu.Unlock()
		for _, ev := range evs {
			handle(ev)
		}
		if from == "" {
			if err := c.list(ctx); err != nil {
				return "", err
			}
			continue
		}
		if err := c.watch(ctx, from, handle); err != nil && ctx.Err() == nil {
			slog.Info("watch ended, reading the list of pods again", "reason", err)
			c.mu.Lock()
			c.version = ""
			c.mu.Unlock()
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
		}
	}
	return "", ctx.Err()
}

func (c *KubeClient) watch(ctx context.Context, from string, handle func(dockerEvent)) error {
	ctx, cancel := context.WithTimeout(ctx, kubeWatchFor+30*time.Second) // also ends a dead connection
	defer cancel()
	started := time.Now()
	resp, err := c.get(ctx, url.Values{"watch": {"1"}, "allowWatchBookmarks": {"true"}, "resourceVersion": {from},
		"timeoutSeconds": {strconv.Itoa(int(kubeWatchFor.Seconds()))}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		var ev struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) && time.Since(started) > time.Second { // the server closed it: watch again
				return nil
			}
			return fmt.Errorf("watch pods: %w", err)
		}
		if ev.Type == "ERROR" {
			var st struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			json.Unmarshal(ev.Object, &st)
			if st.Code == http.StatusGone {
				return errKubeGone
			}
			return fmt.Errorf("watch pods: %d %s", st.Code, st.Message)
		}
		var p pod
		if err := json.Unmarshal(ev.Object, &p); err != nil {
			return fmt.Errorf("watch pods: %w", err)
		}
		c.mu.Lock()
		var evs []dockerEvent
		switch ev.Type {
		case "ADDED", "MODIFIED":
			evs = c.update(&p)
		case "DELETED":
			evs = append(c.update(&p), c.deleted(p.Metadata.UID)...)
		}
		c.version = p.Metadata.ResourceVersion
		c.mu.Unlock()
		for _, ev := range evs {
			handle(ev)
		}
	}
}

func (c *KubeClient) listRunning(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	stale := c.version == ""
	c.mu.Unlock()
	if stale {
		if err := c.list(ctx); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.running))
	for id := range c.running {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

func (c *KubeClient) inspect(_ context.Context, id string) (*containerInfo, error) {
	c.mu.Lock()
	k := c.running[id]
	var ci containerInfo
	dir := ""
	if k != nil {
		ci, dir = *k.info, k.dir
	}
	c.mu.Unlock()
	if k == nil {
		return nil, fmt.Errorf("container %s does not run", shortID(id))
	}
	pid := firstPid(dir)
	if pid == 0 {
		if dir = findCgroup(c.cgroups, id); dir != "" {
			pid = firstPid(dir)
			c.mu.Lock()
			k.dir = dir
			c.mu.Unlock()
		}
	}
	ci.State.Pid = pid
	if pid == 0 {
		return &ci, nil
	}
	// What the pod does not say: the user the image chose, and whether the image passed the build check
	proc := fmt.Sprintf("/proc/%d", pid)
	if ci.Config.User == "" {
		b, _ := os.ReadFile(proc + "/status")
		if _, uid, ok := strings.Cut(string(b), "\nUid:\t"); ok {
			ci.Config.User, _, _ = strings.Cut(uid, "\t")
		}
	}
	if _, err := os.Stat(proc + "/root/etc/hardbase/hardened"); err == nil {
		ci.Config.Labels = map[string]string{"io.hardbase.hardened": "passed", "hardbase.allow-caps": ci.Config.Labels["hardbase.allow-caps"]}
	}
	return &ci, nil
}

func (c *KubeClient) cgroupID(ci *containerInfo) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.running[ci.ID]
	if k == nil || k.dir == "" {
		return 0, errors.New("its cgroup was not found under " + c.cgroups)
	}
	st, err := os.Stat(k.dir)
	if err != nil {
		return 0, err
	}
	return st.Sys().(*syscall.Stat_t).Ino, nil
}

// selfCgroup: a container usually sees its own cgroup as the root of the tree. If it shares the
// node's cgroup namespace, the path starts at the root of the node.
func (c *KubeClient) selfCgroup() (uint64, error) {
	if _, err := os.Stat(filepath.Join(c.cgroups, "cgroup.controllers")); err != nil {
		return 0, errors.New("cgroup v2 is required")
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, err
	}
	dir := cgroupRoot
	if p := strings.TrimSpace(strings.TrimPrefix(string(b), "0::")); p != "/" {
		dir = filepath.Join(c.cgroups, p)
	}
	st, err := os.Stat(dir)
	if err != nil {
		return 0, err
	}
	return st.Sys().(*syscall.Stat_t).Ino, nil
}

// findCgroup returns the directory that holds the processes of a container. Every runtime puts the
// container id in its name (cri-containerd-<id>.scope, crio-<id>.scope, <id>).
func findCgroup(root, id string) (found string) {
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if !strings.Contains(d.Name(), id) || strings.Contains(d.Name(), "conmon") {
			return nil
		}
		filepath.WalkDir(p, func(p string, d fs.DirEntry, err error) error { // crun puts them one level deeper
			if err == nil && d.IsDir() && firstPid(p) != 0 {
				found = p
				return filepath.SkipAll
			}
			return nil
		})
		if found != "" {
			return filepath.SkipAll
		}
		return filepath.SkipDir
	})
	return found
}

func firstPid(dir string) int {
	if dir == "" {
		return 0
	}
	b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return 0
	}
	n := 0
	for _, f := range strings.Fields(string(b)) {
		if pid, err := strconv.Atoi(f); err == nil && pid > 0 && (n == 0 || pid < n) {
			n = pid
		}
	}
	return n
}

// container describes one container of the pod in the terms Docker uses, so that the checks and
// `sentinel status` are the same on both.
func (p *pod) container(id, name string) *containerInfo {
	all := slices.Concat(p.Spec.InitContainers, p.Spec.Containers, p.Spec.EphemeralContainers)
	i := slices.IndexFunc(all, func(c podContainer) bool { return c.Name == name })
	if i < 0 {
		return nil
	}
	c, sc, psc := all[i], all[i].SecurityContext, p.Spec.SecurityContext
	ci := &containerInfo{ID: id, Name: p.Metadata.Name + "/" + name,
		Kube: &podRef{Namespace: p.Metadata.Namespace, Pod: p.Metadata.Name, Container: name, App: p.Metadata.Labels[k8sNameLabel],
			Ephemeral: i >= len(all)-len(p.Spec.EphemeralContainers)}}
	ci.State.Status = "running"
	ci.Config.Image = c.Image
	ci.Config.Labels = map[string]string{"hardbase.allow-caps": p.Metadata.Annotations[kubeCapsNote]}
	if cmd := slices.Concat(c.Command, c.Args); len(c.Command) > 0 {
		ci.Config.Entrypoint, ci.Config.Cmd = cmd[:1], cmd[1:]
	}
	ci.Kube.WithEnforcer = slices.ContainsFunc(p.Spec.Containers, func(c podContainer) bool {
		return len(c.Command) == 1 && c.Command[0] == "/app/sentinel" && len(c.Args) > 0 && c.Args[0] == "enforce"
	})
	if u := cmpPtr(sc.RunAsUser, psc.RunAsUser); u != nil {
		ci.Config.User = strconv.FormatInt(*u, 10)
	}
	is := func(b *bool) bool { return b != nil && *b }
	hc := &ci.HostConfig
	hc.Privileged, hc.ReadonlyRootfs = is(sc.Privileged), is(sc.ReadOnlyRootFilesystem)
	hc.CapAdd, hc.CapDrop = sc.Capabilities.Add, sc.Capabilities.Drop
	if sc.AllowPrivilegeEscalation != nil && !*sc.AllowPrivilegeEscalation {
		hc.SecurityOpt = append(hc.SecurityOpt, "no-new-privileges:true")
	}
	// Without a profile Kubernetes applies none, unless the kubelet sets a default
	seccomp := "unconfined"
	if s := cmpPtr(sc.SeccompProfile, psc.SeccompProfile); s != nil && s.Type != "Unconfined" {
		seccomp = s.Type
	}
	hc.SecurityOpt = append(hc.SecurityOpt, "seccomp="+seccomp)
	if a := cmpPtr(sc.AppArmorProfile, psc.AppArmorProfile); a != nil {
		hc.SecurityOpt = append(hc.SecurityOpt, "apparmor="+a.Type)
	}
	for _, x := range []struct {
		on bool
		to *string
	}{{p.Spec.HostNetwork, &hc.NetworkMode}, {p.Spec.HostPID, &hc.PidMode}, {p.Spec.HostIPC, &hc.IpcMode}} {
		if x.on {
			*x.to = "host"
		}
	}
	hc.Memory = int64(quantity(c.Resources.Limits["memory"]))
	hc.NanoCpus = int64(quantity(c.Resources.Limits["cpu"]) * 1e9)
	for _, port := range c.Ports {
		if ci.Config.ExposedPorts == nil {
			ci.Config.ExposedPorts = map[string]struct{}{}
		}
		ci.Config.ExposedPorts[fmt.Sprintf("%d/%s", port.ContainerPort, strings.ToLower(orDash(port.Protocol, "tcp")))] = struct{}{}
	}
	for _, m := range c.VolumeMounts {
		x := containerMount{Destination: m.MountPath, RW: !m.ReadOnly, Name: m.Name, Type: "volume"}
		if j := slices.IndexFunc(p.Spec.Volumes, func(v podVolume) bool { return v.Name == m.Name }); j >= 0 {
			switch v := p.Spec.Volumes[j]; {
			case v.HostPath != nil:
				x.Type, x.Source = "hostPath", v.HostPath.Path
			case v.EmptyDir != nil:
				x.Type = "emptyDir"
			case v.PVC != nil:
				x.Type, x.Name = "persistentVolumeClaim", v.PVC.ClaimName
			case v.ConfigMap != nil, v.Secret != nil, v.Projected != nil, v.DownwardAPI != nil:
				x.Type, x.RW = "config", false
			}
		}
		ci.Mounts = append(ci.Mounts, x)
	}
	return ci
}

func cmpPtr[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

// quantity reads a Kubernetes amount such as 512Mi, 1G, 500m or 2.
func quantity(s string) float64 {
	unit := 1.0
	for _, u := range []struct {
		suffix string
		n      float64
	}{{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"k", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}, {"m", 1e-3}} {
		if v, ok := strings.CutSuffix(s, u.suffix); ok {
			s, unit = v, u.n
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return n * unit
}
