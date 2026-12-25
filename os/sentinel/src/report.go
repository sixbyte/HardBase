package main

// What the enforcer tells sentinel, and how. The enforcer is the only part that reads Docker.
// It calls sentinel, never the other way round, so it accepts no connection from anywhere:
//
//	POST /enforcer   one event (container start/stop, detection, blocked action)
//	POST /state      what runs now and which policies are in force, for `sentinel status`

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	modeObserve   = "observe"   // start, stop and settings only; needs no kernel privileges
	modeReport    = "report"    // also reports what leaves a policy, blocks nothing
	modeContainer = "container" // blocks, runs as a compose service
	modeHost      = "host"      // blocks, runs as a systemd service on the host

	statePath     = "/state"
	stateSilence  = 90 * time.Second // three missed reports
	stateMaxBytes = 32 << 20
	eventKeep     = 10 * time.Minute // how long an event waits for sentinel
)

// EnforcerState is the report behind `sentinel status`.
type EnforcerState struct {
	Time       string            `json:"time"`
	Mode       string            `json:"mode"`
	Platform   string            `json:"platform,omitempty"` // docker | kubernetes
	Error      string            `json:"error,omitempty"`    // Docker or the Kubernetes API cannot be read
	Hooks      string            `json:"hooks"`
	Checks     map[string]string `json:"checks"`
	Missing    []string          `json:"missing,omitempty"`
	Containers []string          `json:"containers"` // short ids with a policy in force
	Infos      []*containerInfo  `json:"infos"`
	Networks   []networkInfo     `json:"networks"`
}

// ---- enforcer side ----

// sentinelLink finds sentinel. In compose that is a name; a host service has to look it up.
type sentinelLink struct {
	fixed   string // base URL, "" on the host
	project string // compose project to look in (host only)
	dc      containerSource
	client  *http.Client

	mu        sync.Mutex
	base      string
	policyDir string // where Docker keeps the volume with the compiled policies (host only)
}

func (l *sentinelLink) url() string {
	if l.fixed != "" {
		return l.fixed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.base
}

// locate looks up sentinel's address and the policy volume in Docker.
func (l *sentinelLink) locate(ctx context.Context) error {
	if l.fixed != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ids, err := l.dc.listRunning(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		ci, err := l.dc.inspect(ctx, id)
		if err != nil || !isSentinel(ci, l.project) {
			continue
		}
		base, dir := sentinelAddr(ci)
		l.mu.Lock()
		l.base = base
		if dir != "" {
			l.policyDir = dir
		}
		l.mu.Unlock()
		if base != "" {
			return nil
		}
	}
	return fmt.Errorf("no running sentinel in compose project %q", l.project)
}

func isSentinel(ci *containerInfo, project string) bool {
	lb := ci.Config.Labels
	return lb["com.docker.compose.project"] == project && lb["com.docker.compose.service"] == "sentinel" &&
		lb["com.docker.compose.container-number"] != "" && // images built by compose carry the two labels above too
		lb["com.docker.compose.oneoff"] != "True" && len(ci.Config.Entrypoint) == 1 && ci.Config.Entrypoint[0] == "/app/sentinel"
}

func sentinelAddr(ci *containerInfo) (base, policyDir string) {
	var ips []string
	for _, n := range ci.NetworkSettings.Networks {
		if a, err := netip.ParseAddr(n.IPAddress); err == nil {
			ips = append(ips, a.String())
		}
	}
	slices.Sort(ips)
	if len(ips) > 0 {
		base = "http://" + net.JoinHostPort(ips[0], "2801")
	}
	for _, m := range ci.Mounts {
		if m.Destination == "/etc/hardbase/policies" {
			policyDir = m.Source
		}
	}
	return base, policyDir
}

// post sends v once. A refusal (4xx) is final and not an error worth repeating.
func (l *sentinelLink) post(path string, v any) error {
	base := l.url()
	if base == "" {
		if err := l.locate(context.Background()); err != nil {
			return err
		}
		base = l.url()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	resp, err := l.client.Post(base+path, "application/json", bytes.NewReader(b))
	if err != nil {
		l.mu.Lock()
		l.base = "" // it may have a new address
		l.mu.Unlock()
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("sentinel: status %d", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		slog.Error("sentinel refused a report", "path", path, "status", resp.StatusCode)
	}
	return nil
}

// relayOutput hands every event to sentinel, including the ones that only go to the log. It waits
// for a sentinel that is starting or restarting instead of dropping what happened meanwhile.
type relayOutput struct{ link *sentinelLink }

func (o *relayOutput) Name() string { return "sentinel" }
func (o *relayOutput) IsLog() bool  { return true }
func (o *relayOutput) Send(ev Event) error {
	for {
		err := o.link.post("/enforcer", ev)
		if err == nil {
			return nil
		}
		if t, perr := time.Parse(time.RFC3339Nano, ev.Time); perr != nil || time.Since(t) > eventKeep {
			slog.Error("event not delivered to sentinel", "type", ev.Type, "err", err)
			return nil
		}
		time.Sleep(2 * time.Second)
	}
}

// reportState sends the state when something changed, and at least every reconcileEvery.
func (e *Enforcer) reportState(ctx context.Context) {
	for {
		if err := e.link.post(statePath, e.snapshot(ctx)); err != nil {
			slog.Warn("cannot report to sentinel", "err", err)
		}
		select {
		case <-e.dirty:
			select { // several containers usually start together
			case <-time.After(500 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			select {
			case <-e.dirty:
			default:
			}
		case <-time.After(reconcileEvery):
		case <-ctx.Done():
			return
		}
	}
}

func (e *Enforcer) changed() {
	select {
	case e.dirty <- struct{}{}:
	default:
	}
}

func (e *Enforcer) snapshot(ctx context.Context) *EnforcerState {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	st := &EnforcerState{Time: time.Now().UTC().Format(time.RFC3339), Mode: e.mode, Platform: e.dc.kind()}
	ids, err := e.dc.listRunning(ctx)
	if err == nil {
		st.Networks, err = e.dc.networks(ctx)
	}
	if err != nil {
		st.Error = err.Error()
	}
	for _, id := range ids {
		if ci, err := e.dc.inspect(ctx, id); err == nil {
			st.Infos = append(st.Infos, ci)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.k != nil {
		st.Hooks = e.k.hooks
	}
	st.Checks, st.Missing = e.checks, slices.Clone(e.missing)
	for id := range e.targets {
		st.Containers = append(st.Containers, shortID(id))
	}
	slices.Sort(st.Containers)
	return st
}

// hostPolicies reads the policies from the volume Docker keeps for sentinel. The last copy is kept
// in dir, so that a service started before the containers already knows them.
func hostPolicies(l *sentinelLink, dir string) func() map[string]*Policy {
	kept := cachedPolicies(2*time.Second, func() string { return dir })
	return func() map[string]*Policy {
		l.mu.Lock()
		src := l.policyDir
		l.mu.Unlock()
		if src != "" && readPolicyBundle(src) != nil {
			b, err := os.ReadFile(filepath.Join(src, policyBundle))
			old, _ := os.ReadFile(filepath.Join(dir, policyBundle))
			if err == nil && !bytes.Equal(b, old) {
				if err := writeAtomic(filepath.Join(dir, policyBundle), b); err != nil {
					slog.Error("cannot keep a copy of the policies", "err", err)
				}
			}
		}
		return kept()
	}
}

// ---- sentinel side ----

// enforcerHandler receives the enforcer's events and sends them to sentinel's outputs.
func enforcerHandler(out *Dispatcher) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev Event
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&ev) != nil || ev.Type == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ev.Host = hostname
		if ev.Source != "docker" && ev.Source != "kubernetes" {
			ev.Source = "enforcer"
		}
		out.Emit(ev)
		w.WriteHeader(http.StatusNoContent)
	})
}

// stateStore keeps the last report of the enforcer and notices when the reports stop.
type stateStore struct {
	out    *Dispatcher
	mu     sync.Mutex
	raw    []byte
	last   time.Time
	silent bool
}

func (s *stateStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var st EnforcerState
		b, err := io.ReadAll(io.LimitReader(r.Body, stateMaxBytes))
		if err != nil || json.Unmarshal(b, &st) != nil || st.Mode == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.raw, s.last = b, time.Now()
		back := s.silent
		s.silent = false
		s.mu.Unlock()
		if back {
			s.out.Emit(newEvent("agent", "agent.enforcer_recovered", SevInfo, "sentinel", "The enforcer reports again"))
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet: // describes every container of the host: only for `sentinel status` in this container
		if h, _, _ := net.SplitHostPort(r.RemoteAddr); h == "" || !net.ParseIP(h).IsLoopback() {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		b, silent := s.raw, s.silent
		s.mu.Unlock()
		if b == nil || silent {
			http.Error(w, "no current report", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *stateStore) check(now time.Time) {
	s.mu.Lock()
	gone := !s.silent && now.Sub(s.last) > stateSilence
	if gone {
		s.silent = true
	}
	s.mu.Unlock()
	if gone {
		s.out.Emit(newEvent("agent", "agent.enforcer_silent", SevHigh, "sentinel",
			"No report from the enforcer: containers are not monitored, and containers started from now on may not be enforced"))
	}
}

func (s *stateStore) watch(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case now := <-t.C:
			s.check(now)
		case <-ctx.Done():
			return
		}
	}
}

// fetchState asks the running sentinel for the enforcer's last report.
func fetchState() (*EnforcerState, error) {
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get(selfURL() + statePath)
	if err != nil {
		return nil, fmt.Errorf("sentinel does not run in this container (use `docker compose exec sentinel`): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, errors.New("no current report from the enforcer: it is starting, or not running " +
			"(`docker compose logs enforcer`; with ENFORCE=host: `systemctl status hardbase-enforcer`; on Kubernetes: `kubectl logs -c enforcer`)")
	}
	var st EnforcerState
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, fmt.Errorf("report of the enforcer: status %d: %w", resp.StatusCode, err)
	}
	return &st, nil
}

// newLink builds the way to sentinel for a mode.
func newLink(mode string, dc containerSource) *sentinelLink {
	l := &sentinelLink{dc: dc, client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	if mode == modeHost {
		l.project = envOr("HARDBASE_PROJECT", "hardbase")
	} else {
		l.fixed = strings.TrimSuffix(envOr("SENTINEL_URL", "http://sentinel:2801"), "/")
	}
	return l
}
