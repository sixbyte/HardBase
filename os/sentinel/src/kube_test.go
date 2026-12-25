package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	podSpec = `"spec":{"securityContext":{"runAsUser":999,"seccompProfile":{"type":"RuntimeDefault"}},
	  "containers":[{"name":"c","image":"r/hardbase/redis:1","env":[{"name":"X","value":"s3cret"}],"ports":[{"containerPort":6379}],
	    "volumeMounts":[{"name":"data","mountPath":"/data"},{"name":"conf","mountPath":"/secrets"}],
	    "securityContext":{"readOnlyRootFilesystem":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
	    "resources":{"limits":{"memory":"256Mi","cpu":"500m"}}}],
	  "ephemeralContainers":[{"name":"dbg","image":"busybox"}],
	  "volumes":[{"name":"data","emptyDir":{}},{"name":"conf","secret":{}}]}`
	running = `{"name":"c","ready":true,"containerID":"containerd://aaa","state":{"running":{}}}`
)

func podJSON(version, meta, status string) string {
	return fmt.Sprintf(`{"metadata":{"name":"redis-0","namespace":"ns","uid":"u1","resourceVersion":"%s","labels":{"app.kubernetes.io/name":"redis"}%s},%s,"status":{%s}}`,
		version, meta, podSpec, status)
}

func parsePod(t *testing.T, s string) *pod {
	t.Helper()
	var p pod
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func newTestKube(url string) *KubeClient {
	return &KubeClient{base: url, node: "n1", client: http.DefaultClient, running: map[string]*kubeContainer{}, ended: map[string]string{}, pods: map[string]*pod{}}
}

func actions(evs []dockerEvent) string {
	var a []string
	for _, e := range evs {
		s := e.Action + "=" + e.Actor.ID
		if c, ok := e.Actor.Attributes["exitCode"]; ok {
			s += "(" + c + ")"
		}
		a = append(a, s)
	}
	return strings.Join(a, " ")
}

func TestKubePodChanges(t *testing.T) {
	c := newTestKube("")
	for _, s := range []struct{ name, meta, status, want string }{
		{"starts", "", `"containerStatuses":[` + running + `]`, "start=aaa"},
		{"no change", "", `"containerStatuses":[` + running + `]`, ""},
		{"not ready", "", `"containerStatuses":[` + strings.Replace(running, "true", "false", 1) + `]`, "health_status: unhealthy=aaa"},
		{"killed and restarted", "", `"containerStatuses":[{"name":"c","containerID":"containerd://bbb","state":{"running":{}},
		   "lastState":{"terminated":{"containerID":"containerd://aaa","exitCode":137,"reason":"OOMKilled"}}}]`, "oom=aaa die=aaa(137) start=bbb"},
		{"short run between two updates", "", `"containerStatuses":[{"name":"c","containerID":"containerd://ccc",
		   "state":{"terminated":{"containerID":"containerd://ccc","exitCode":1}},"lastState":{"terminated":{"containerID":"containerd://bbb","exitCode":0}}}]`,
			"die=bbb(0) start=ccc die=ccc(1)"},
		{"debug container", "", `"ephemeralContainerStatuses":[{"name":"dbg","containerID":"containerd://ddd","state":{"running":{}}}]`, "start=ddd"},
		{"pod deleted", `,"deletionTimestamp":"2026-12-25T00:00:00Z"`, `"ephemeralContainerStatuses":[{"name":"dbg","containerID":"containerd://ddd",
		   "state":{"terminated":{"containerID":"containerd://ddd","exitCode":143}}}]`, "die=ddd(143) stop=ddd"},
	} {
		evs := c.update(parsePod(t, podJSON("1", s.meta, s.status)))
		if got := actions(evs); got != s.want {
			t.Errorf("%s:\n got %q\nwant %q", s.name, got, s.want)
		}
		if s.name == "debug container" && evs[0].Actor.Attributes["ephemeral"] != "true" {
			t.Error("a debug container is not marked")
		}
	}
}

func TestKubeContainerInfo(t *testing.T) {
	ci := parsePod(t, podJSON("1", `,"annotations":{"io.hardbase/allow-caps":"BPF"}`, "")).container("aaa", "c")
	d, ch := memDispatcher()
	w := &Watcher{dc: newTestKube(""), out: d}
	w.checkHardening(ci)
	ci.HostConfig.ReadonlyRootfs = false
	ci.HostConfig.CapAdd = []string{"BPF", "SYS_ADMIN"}
	ci.Mounts = append(ci.Mounts, containerMount{Source: "/run/containerd/containerd.sock"})
	w.checkHardening(ci)
	ev := <-ch // only the second call reports
	if v := ev.Details["violations"]; v != "cap_add:SYS_ADMIN,rootfs_writable,docker_socket_mounted" {
		t.Errorf("violations: %s", v)
	}
	if r := ev.Container; ev.Source != "kubernetes" || r.Namespace != "ns" || r.Pod != "redis-0" || r.Name != "redis-0/c" || r.Service != "redis" {
		t.Errorf("event does not name the pod: %+v %+v", ev, ev.Container)
	}
	if ci.Config.User != "999" || ci.HostConfig.Memory != 256<<20 || ci.HostConfig.NanoCpus != 5e8 {
		t.Errorf("user %s, memory %d, cpu %d", ci.Config.User, ci.HostConfig.Memory, ci.HostConfig.NanoCpus)
	}
	if !ci.Mounts[0].RW || ci.Mounts[1].RW {
		t.Errorf("emptyDir is writable, a secret is not: %+v", ci.Mounts)
	}
	if b, _ := json.Marshal(ci); strings.Contains(string(b), "s3cret") {
		t.Error("environment variables must not leave the API client")
	}
}

// What changes while the watch is down is found by the next list, and the first list is not news.
func TestKubeListAndWatch(t *testing.T) {
	step := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fieldSelector") != "spec.nodeName=n1" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("request: %s %v", r.URL, r.Header)
		}
		if r.URL.Query().Get("watch") == "" {
			step++
			status := `"containerStatuses":[` + running + `]`
			if step > 1 {
				status = `"containerStatuses":[` + strings.Replace(running, "aaa", "bbb", 1) + `]`
			}
			fmt.Fprintf(w, `{"metadata":{"resourceVersion":"%d"},"items":[%s]}`, step*10, podJSON("1", "", status))
			return
		}
		if step == 1 {
			fmt.Fprint(w, `{"type":"ERROR","object":{"code":410,"message":"too old"}}`)
			return
		}
		fmt.Fprintf(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"21"}}}{"type":"DELETED","object":%s}`,
			podJSON("22", "", `"containerStatuses":[`+strings.Replace(running, "aaa", "bbb", 1)+`]`))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := newTestKube(srv.URL)
	c.credentials = t.TempDir()
	os.WriteFile(filepath.Join(c.credentials, "token"), []byte("tok\n"), 0o600)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if ids, err := c.listRunning(ctx); err != nil || len(ids) != 1 || ids[0] != "aaa" {
		t.Fatalf("running: %v %v", ids, err)
	}
	var evs []dockerEvent
	c.events(ctx, "", func(ev dockerEvent) {
		if evs = append(evs, ev); ev.Action == "stop" && ev.Actor.ID == "bbb" {
			cancel()
		}
	})
	if got := actions(evs); got != "stop=aaa start=bbb stop=bbb" {
		t.Errorf("events: %q", got)
	}
}

func TestFindCgroup(t *testing.T) {
	root := t.TempDir()
	for dir, procs := range map[string]string{
		"kubepods.slice/pod1.slice/cri-containerd-aaa.scope": "42\n7\n",
		"kubepods.slice/pod2.slice/crio-conmon-bbb.scope":    "5\n",
		"kubepods.slice/pod2.slice/crio-bbb.scope":           "",
		"kubepods.slice/pod2.slice/crio-bbb.scope/container": "9\n",
	} {
		os.MkdirAll(filepath.Join(root, dir), 0o700)
		os.WriteFile(filepath.Join(root, dir, "cgroup.procs"), []byte(procs), 0o600)
	}
	if d := findCgroup(root, "aaa"); firstPid(d) != 7 {
		t.Errorf("containerd: %q", d)
	}
	if d := findCgroup(root, "bbb"); filepath.Base(d) != "container" || firstPid(d) != 9 {
		t.Errorf("CRI-O with crun: %q", d)
	}
	if d := findCgroup(root, "zzz"); d != "" {
		t.Errorf("unknown container: %q", d)
	}
}

func TestClusterDNS(t *testing.T) {
	as := nameservers("search a.svc\nnameserver 10.96.0.10\noptions ndots:5\n")
	if len(as) != 1 {
		t.Fatalf("nameservers: %v", as)
	}
	pl := &plan{Dests: map[destRule]bool{}}
	pl.allowDNS(as[0])
	if !pl.Dests[destRule{protoUDP, 53, netip.MustParsePrefix("::ffff:10.96.0.10/128")}] {
		t.Errorf("DNS is not allowed: %v", pl.Dests)
	}
}
