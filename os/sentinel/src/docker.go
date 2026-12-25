package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// containerSource is where the enforcer learns which containers run: Docker, or Kubernetes (kube.go).
type containerSource interface {
	kind() string  // the source named in events
	title() string // for messages
	listRunning(ctx context.Context) ([]string, error)
	inspect(ctx context.Context, id string) (*containerInfo, error)
	events(ctx context.Context, since string, handle func(dockerEvent)) (last string, err error)
	networks(ctx context.Context) ([]networkInfo, error)
	cgroupID(ci *containerInfo) (uint64, error)
	selfCgroup() (uint64, error)
	cgroupMount() string // where the cgroup tree of the host is visible
}

func (c *DockerClient) kind() string  { return "docker" }
func (c *DockerClient) title() string { return "Docker" }

func (c *DockerClient) cgroupMount() string { return cgroupRoot }

func (c *DockerClient) selfCgroup() (uint64, error) { return cgroupID("self") }

func (c *DockerClient) cgroupID(ci *containerInfo) (uint64, error) {
	return cgroupID(strconv.Itoa(ci.State.Pid))
}

func (c *DockerClient) networks(ctx context.Context) (l []networkInfo, err error) {
	return l, c.get(ctx, "/networks", &l)
}

// DockerClient is a read-only Docker Engine API client.
// Only the enforcer has one. It has no method that changes anything, and reads only the fields of
// containerInfo: environment variables, which may hold secrets, never leave Docker.
type DockerClient struct {
	base   string
	client *http.Client
}

func newDockerClient(host string) (*DockerClient, error) {
	u, err := url.Parse(host)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "tcp", "http":
		return &DockerClient{base: "http://" + u.Host, client: &http.Client{}}, nil
	case "unix":
		path := u.Path
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
		return &DockerClient{base: "http://docker", client: &http.Client{Transport: tr}}, nil
	}
	return nil, fmt.Errorf("unsupported DOCKER_HOST %q", host)
}

type dockerEvent struct {
	Type   string `json:"Type"`
	Action string `json:"Action"`
	Actor  struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
	TimeNano int64 `json:"timeNano"`
}

type containerInfo struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Status string `json:"Status"`
		Pid    int    `json:"Pid"`
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image        string              `json:"Image"`
		User         string              `json:"User"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Healthcheck  *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool              `json:"Privileged"`
		CapAdd         []string          `json:"CapAdd"`
		CapDrop        []string          `json:"CapDrop"`
		ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
		SecurityOpt    []string          `json:"SecurityOpt"`
		NetworkMode    string            `json:"NetworkMode"`
		PidMode        string            `json:"PidMode"`
		IpcMode        string            `json:"IpcMode"`
		Tmpfs          map[string]string `json:"Tmpfs"`
		Memory         int64             `json:"Memory"`
		NanoCpus       int64             `json:"NanoCpus"`
		PidsLimit      *int64            `json:"PidsLimit"`
		PortBindings   map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts          []containerMount `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]struct {
			NetworkID string `json:"NetworkID"`
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
	Kube   *podRef `json:"Kube,omitempty"` // set on Kubernetes only
	cgroup string  // its directory in the cgroup tree, Kubernetes only
}

type containerMount struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

// ref names the container in events.
func (ci *containerInfo) ref() ContainerRef {
	r := ContainerRef{ID: shortID(ci.ID), Name: strings.TrimPrefix(ci.Name, "/"), Image: ci.Config.Image,
		Service: ci.Config.Labels["com.docker.compose.service"], Project: ci.Config.Labels["com.docker.compose.project"]}
	if k := ci.Kube; k != nil {
		r.Service, r.Namespace, r.Pod = k.App, k.Namespace, k.Pod
	}
	return r
}

func (c *DockerClient) inspect(ctx context.Context, id string) (*containerInfo, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/containers/"+id+"/json", nil)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("inspect %s: status %d", id, resp.StatusCode)
	}
	var ci containerInfo
	return &ci, json.NewDecoder(resp.Body).Decode(&ci)
}

func (c *DockerClient) listRunning(ctx context.Context) ([]string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/containers/json", nil)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var list []struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, x := range list {
		ids = append(ids, x.ID)
	}
	return ids, nil
}

// Watcher turns Docker events into start/stop logs and detections. It runs inside the enforcer.
type Watcher struct {
	dc       containerSource
	out      *Dispatcher
	prefixes []string // image name prefixes treated as HardBase-managed
	mu       sync.Mutex
	cache    map[string]*containerInfo
	events   chan dockerEvent
}

func (w *Watcher) managed(image string) bool {
	return managedImage(w.prefixes, image)
}

func (w *Watcher) info(ctx context.Context, id string) *containerInfo {
	w.mu.Lock()
	ci := w.cache[id]
	w.mu.Unlock()
	if ci != nil {
		return ci
	}
	ci, err := w.dc.inspect(ctx, id)
	if err != nil {
		return nil
	}
	w.mu.Lock()
	w.cache[id] = ci
	w.mu.Unlock()
	return ci
}

func refFrom(ev dockerEvent) *ContainerRef {
	a := ev.Actor.Attributes
	return &ContainerRef{ID: shortID(ev.Actor.ID), Name: a["name"], Image: a["image"],
		Service: a["com.docker.compose.service"] + a["app"], Project: a["com.docker.compose.project"],
		Namespace: a["namespace"], Pod: a["pod"]}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// Run handles events in their own goroutine, so that reporting never delays putting a policy in force.
func (w *Watcher) Run(ctx context.Context) {
	for {
		select {
		case ev := <-w.events:
			w.handle(ctx, ev)
		case <-ctx.Done():
			return
		}
	}
}

// events reads container events until the stream ends and returns the time of the last one.
func (c *DockerClient) events(ctx context.Context, since string, handle func(dockerEvent)) (string, error) {
	q := url.Values{}
	q.Set("since", since)
	q.Set("filters", `{"type":["container"]}`)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/events?"+q.Encode(), nil)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("events: status %d", resp.StatusCode)
	}
	last := ""
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev dockerEvent
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		if ev.TimeNano > 0 {
			last = fmt.Sprintf("%d.%09d", ev.TimeNano/1e9, ev.TimeNano%1e9+1)
		}
		handle(ev)
	}
	return last, sc.Err()
}

func (w *Watcher) handle(ctx context.Context, de dockerEvent) {
	action := de.Action
	cmd := ""
	if i := strings.Index(action, ": "); i > 0 { // e.g. "exec_create: /bin/sh -c id"
		action, cmd = action[:i], action[i+2:]
	}
	ref := refFrom(de)
	attr := de.Actor.Attributes

	switch action {
	case "start":
		ev := newEvent("container_lifecycle", "container.start", SevInfo, w.dc.kind(), "Container started: "+ref.Name)
		ev.Container = ref
		w.out.Emit(ev)
		if attr["ephemeral"] == "true" {
			ev := newEvent("detection", "detection.debug_container", SevHigh, w.dc.kind(), "Debug container added to a running pod: "+ref.Name)
			ev.Rule = "debug-container"
			ev.Container = ref
			w.out.Emit(ev)
		}
		if ci, err := w.dc.inspect(ctx, de.Actor.ID); err == nil {
			w.mu.Lock()
			w.cache[de.Actor.ID] = ci
			w.mu.Unlock()
			w.checkHardening(ci)
		}
	case "stop":
		ev := newEvent("container_lifecycle", "container.stop", SevInfo, w.dc.kind(), "Container stopped: "+ref.Name)
		ev.Container = ref
		w.out.Emit(ev)
	case "die":
		code := attr["exitCode"]
		sev, msg := SevInfo, "Container exited: "+ref.Name+" (exit "+code+")"
		// 0: clean exit / 143: SIGTERM. 137 can also be a SIGKILL after stop, so it stays at medium
		if code != "0" && code != "143" {
			sev = SevMedium
			msg = "Container exited abnormally: " + ref.Name + " (exit " + code + ")"
		}
		ev := newEvent("container_lifecycle", "container.die", sev, w.dc.kind(), msg)
		ev.Container = ref
		ev.Details = map[string]string{"exit_code": code}
		w.out.Emit(ev)
	case "restart":
		ev := newEvent("container_lifecycle", "container.restart", SevLow, w.dc.kind(), "Container restarted: "+ref.Name)
		ev.Container = ref
		w.out.Emit(ev)
	case "oom":
		ev := newEvent("container_lifecycle", "container.oom", SevMedium, w.dc.kind(), "Process killed by the memory limit (OOM): "+ref.Name)
		ev.Container = ref
		w.out.Emit(ev)
	case "health_status":
		if strings.Contains(attr["health_status"], "unhealthy") || strings.Contains(de.Action, "unhealthy") {
			ev := newEvent("container_lifecycle", "container.unhealthy", SevMedium, w.dc.kind(), "Health check failing: "+ref.Name)
			ev.Container = ref
			w.out.Emit(ev)
		}
	case "destroy":
		w.mu.Lock()
		delete(w.cache, de.Actor.ID)
		w.mu.Unlock()
	case "exec_create":
		ci := w.info(ctx, de.Actor.ID)
		if ci != nil && isHealthcheck(ci, cmd) {
			return // Docker health checks also arrive as exec events; skip them
		}
		if ci != nil && isStatusView(ci, cmd) {
			// `docker compose exec sentinel /app/sentinel status` is read-only; keep an audit record
			ev := newEvent("audit", "audit.status_viewed", SevInfo, w.dc.kind(), "Security status viewed via "+ref.Name)
			ev.Container = ref
			ev.Process = &ProcessRef{Cmdline: cmd}
			w.out.Emit(ev)
			return
		}
		sev := SevMedium
		msg := "Command executed inside container: " + ref.Name
		if w.managed(ref.Image) {
			// HardBase images have no shell or admin tools, so any exec is unexpected
			sev = SevHigh
			msg = "Unexpected exec into a HardBase container: " + ref.Name
		}
		ev := newEvent("detection", "detection.container_exec", sev, w.dc.kind(), msg)
		ev.Rule = "exec-into-container"
		ev.Container = ref
		ev.Process = &ProcessRef{Cmdline: cmd}
		w.out.Emit(ev)
	}
}

// isStatusView reports whether an exec only runs `sentinel status` inside the sentinel container.
func isStatusView(ci *containerInfo, cmd string) bool {
	if len(ci.Config.Entrypoint) == 0 || ci.Config.Entrypoint[0] != "/app/sentinel" {
		return false
	}
	f := strings.Fields(cmd)
	return len(f) >= 2 && f[0] == "/app/sentinel" && f[1] == "status"
}

func isHealthcheck(ci *containerInfo, cmd string) bool {
	if ci.Config.Healthcheck == nil || len(ci.Config.Healthcheck.Test) < 2 {
		return false
	}
	t := ci.Config.Healthcheck.Test
	var hc string
	switch t[0] {
	case "CMD":
		hc = strings.Join(t[1:], " ")
	case "CMD-SHELL":
		hc = "/bin/sh -c " + strings.Join(t[1:], " ")
	}
	return hc != "" && strings.TrimSpace(cmd) == strings.TrimSpace(hc)
}

// checkHardening verifies that a HardBase-managed container runs with the hardening policy.
func (w *Watcher) checkHardening(ci *containerInfo) {
	if !w.managed(ci.Config.Image) {
		return
	}
	var v []string
	hc := ci.HostConfig
	enforcer := isEnforcer(ci) // the one container that reads Docker and may load kernel checks
	if hc.Privileged {
		v = append(v, "privileged")
	}
	allowed := map[string]bool{}
	for _, c := range strings.Split(ci.Config.Labels["hardbase.allow-caps"], ",") {
		allowed[strings.TrimSpace(c)] = true
	}
	for _, c := range hc.CapAdd {
		if !allowed[strings.TrimPrefix(c, "CAP_")] {
			v = append(v, "cap_add:"+c)
		}
	}
	if !hc.ReadonlyRootfs {
		v = append(v, "rootfs_writable")
	}
	if u := ci.Config.User; !enforcer && (u == "" || u == "0" || u == "root" || strings.HasPrefix(u, "0:")) {
		v = append(v, "runs_as_root")
	}
	nnp := false
	for _, o := range hc.SecurityOpt {
		if strings.HasPrefix(o, "no-new-privileges") && !strings.HasSuffix(o, "false") {
			nnp = true
		}
	}
	if !nnp {
		v = append(v, "no_new_privileges_missing")
	}
	for k, m := range map[string]string{"network": hc.NetworkMode, "pid": hc.PidMode, "ipc": hc.IpcMode} {
		if m == "host" && !(k == "pid" && (enforcer || besideEnforcer(ci))) {
			v = append(v, "host_"+k)
		}
	}
	for _, m := range ci.Mounts {
		if runtimeSocket(m.Source) && !enforcer {
			v = append(v, "docker_socket_mounted")
		}
	}
	if len(v) == 0 {
		return
	}
	ev := newEvent("detection", "detection.hardening_violation", SevHigh, w.dc.kind(),
		"Container started with settings that break the hardening policy: "+strings.TrimPrefix(ci.Name, "/"))
	ev.Rule = "runtime-hardening"
	ref := ci.ref()
	ev.Container = &ref
	ev.Details = map[string]string{"violations": strings.Join(v, ",")}
	w.out.Emit(ev)
}

// runtimeSocket reports whether a mounted path gives control over the container runtime.
func runtimeSocket(p string) bool {
	switch filepath.Base(p) {
	case "docker.sock", "containerd.sock", "crio.sock":
		return true
	}
	return false
}

// isEnforcer recognises the `sentinel enforce` container. Its other settings are still checked.
func isEnforcer(ci *containerInfo) bool {
	return len(ci.Config.Entrypoint) == 1 && ci.Config.Entrypoint[0] == "/app/sentinel" &&
		len(ci.Config.Cmd) > 0 && ci.Config.Cmd[0] == "enforce"
}

// besideEnforcer recognises sentinel in the enforcer's pod: a pod shares one setting for the host's process list.
func besideEnforcer(ci *containerInfo) bool { return ci.Kube != nil && ci.Kube.WithEnforcer }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
