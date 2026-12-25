package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memOutput struct{ ch chan Event }

func (o *memOutput) Name() string        { return "mem" }
func (o *memOutput) Send(ev Event) error { o.ch <- ev; return nil }

func memDispatcher() (*Dispatcher, chan Event) {
	o := &memOutput{ch: make(chan Event, 10)}
	return NewDispatcher(SevInfo, []Output{o}), o.ch
}

func want(t *testing.T, ch chan Event, typ string) {
	t.Helper()
	select {
	case ev := <-ch:
		if ev.Type != typ {
			t.Errorf("got event %s, want %s", ev.Type, typ)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("no event, want %s", typ)
	}
}

func TestStateStore(t *testing.T) {
	d, ch := memDispatcher()
	s := &stateStore{out: d, last: time.Now()}
	do := func(method, body, from string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, statePath, strings.NewReader(body))
		r.RemoteAddr = from
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if c := do("GET", "", "127.0.0.1:1").Code; c != http.StatusServiceUnavailable {
		t.Errorf("before the first report: %d", c)
	}
	if c := do("POST", `{"mode":"host"}`, "172.18.0.1:1").Code; c != http.StatusNoContent {
		t.Errorf("report refused: %d", c)
	}
	if c := do("GET", "", "172.18.0.5:1").Code; c != http.StatusForbidden {
		t.Errorf("another container may read the report: %d", c)
	}
	if w := do("GET", "", "127.0.0.1:1"); w.Code != 200 || !strings.Contains(w.Body.String(), "host") {
		t.Errorf("status cannot read the report: %d %s", w.Code, w.Body)
	}
	s.check(time.Now().Add(stateSilence - 5*time.Second))
	s.check(time.Now().Add(stateSilence + time.Second))
	s.check(time.Now().Add(2 * stateSilence)) // reported once
	want(t, ch, "agent.enforcer_silent")
	if c := do("GET", "", "127.0.0.1:1").Code; c != http.StatusServiceUnavailable {
		t.Errorf("an old report is shown as current: %d", c)
	}
	do("POST", `{"mode":"host"}`, "172.18.0.1:1")
	want(t, ch, "agent.enforcer_recovered")
}

// The host service has no compose DNS: it finds sentinel and the policy volume through Docker.
func TestHostLink(t *testing.T) {
	vol, keep := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(vol, policyBundle), []byte(`[{"image":"nginx"}]`), 0o644)
	container := func(project, service, number string) string {
		return `{"Id":"x","Config":{"Image":"hardbase/sentinel:dev","Entrypoint":["/app/sentinel"],"Labels":{"com.docker.compose.project":"` +
			project + `","com.docker.compose.service":"` + service + `","com.docker.compose.container-number":"` + number + `"},"Env":["TOKEN=secret"]},"Mounts":[{"Destination":"/etc/hardbase/policies","Source":"` + vol +
			`"}],"NetworkSettings":{"Networks":{"b":{"IPAddress":"172.19.0.3"},"a":{"IPAddress":"172.18.0.3"},"c":{"IPAddress":""}}}}`
	}
	all := map[string]string{"othersentinel": container("other", "sentinel", "1"), "hbpolicy": container("hb", "policy", "1"),
		"plainrun": container("hb", "sentinel", ""), "hbsentinel": container("hb", "sentinel", "1")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s: Docker is only read", r.Method, r.URL)
		}
		if r.URL.Path == "/containers/json" {
			w.Write([]byte(`[{"Id":"othersentinel"},{"Id":"hbpolicy"},{"Id":"plainrun"},{"Id":"hbsentinel"}]`))
			return
		}
		w.Write([]byte(all[strings.Split(r.URL.Path, "/")[2]]))
	}))
	defer srv.Close()
	dc, _ := newDockerClient(srv.URL)
	t.Setenv("HARDBASE_PROJECT", "hb")
	l := newLink(modeHost, dc)
	if err := l.locate(t.Context()); err != nil || l.url() != "http://172.18.0.3:2801" {
		t.Fatalf("sentinel at %q, %v", l.url(), err)
	}
	if hostPolicies(l, keep)()["nginx"] == nil {
		t.Error("policy volume not read")
	}
	os.Remove(filepath.Join(vol, policyBundle)) // Docker or the volume is not there yet after a reboot
	if hostPolicies(l, keep)()["nginx"] == nil {
		t.Error("the last known policies are lost")
	}
	ci, _ := dc.inspect(t.Context(), "hbsentinel")
	if b, _ := json.Marshal(ci); strings.Contains(string(b), "secret") {
		t.Error("environment variables of containers must not be reported")
	}
}
