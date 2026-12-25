package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, body string) (*Policy, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(f, []byte("image: x\nexecutables: [/app/x]\nwritable: [/tmp]\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := loadPolicies([]string{f})
	if err != nil {
		return nil, err
	}
	return ps[0], nil
}

func TestOnViolationDefaults(t *testing.T) {
	p, err := load(t, "on_violation:\n  file: {action: allow}\n  network: {notify: false}\n")
	if err != nil {
		t.Fatal(err)
	}
	v := p.OnViolation
	if !v.Exec.blocks() || !v.Exec.notifies() {
		t.Errorf("exec: %s, want block and notify by default", v.Exec)
	}
	if v.File.blocks() || !v.File.notifies() {
		t.Errorf("file: %s", v.File)
	}
	if !v.Network.blocks() || v.Network.notifies() {
		t.Errorf("network: %s", v.Network)
	}
	for _, bad := range []string{"on_violation: {exec: {action: deny}}\n", "on_violation: {exec: {notfy: false}}\n", "on_violation: {files: {action: block}}\n"} {
		if _, err := load(t, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// lookup does what dest_match and check_dest do in the kernel.
func lookup(pl *plan, proto uint8, addr string, port uint16) bool {
	a := netip.AddrFrom16(netip.MustParseAddr(addr).As16())
	match := func(proto uint8, port uint16) bool {
		best, ok := -1, false
		for r, allow := range pl.Dests {
			if r.Proto == proto && r.Port == port && r.Prefix.Contains(a) && r.Prefix.Bits() > best {
				best, ok = r.Prefix.Bits(), allow
			}
		}
		return ok
	}
	return match(proto, port) || match(0, 0)
}

func TestDestinations(t *testing.T) {
	resolve := func(string) []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("10.9.9.9")}
	}
	type c struct {
		proto uint8
		addr  string
		port  uint16
		want  bool
	}
	for body, cases := range map[string][]c{
		"network: {egress: []}\n": {{protoTCP, "192.0.2.1", 443, false}, {protoTCP, "10.0.0.1", 80, false}},
		"network: {connect: [{service: db, ports: [5432/tcp]}]}\n": {
			{protoTCP, "172.18.0.3", 5432, true}, {protoUDP, "172.18.0.3", 5432, false},
			{protoTCP, "172.18.0.3", 22, false}, {protoTCP, "192.0.2.1", 5432, false}, {protoTCP, "fd00::3", 5432, true}},
		"network: {egress: [{ports: [443/tcp]}]}\n": { // public only: private stays closed
			{protoTCP, "192.0.2.1", 443, true}, {protoTCP, "10.0.0.1", 443, false}, {protoTCP, "2001:db8::1", 443, true}, {protoTCP, "fd00::1", 443, false}},
		"network: {connect: [{cidr: 10.0.0.53/32, ports: [443/tcp]}], egress: [{ports: [443/tcp]}]}\n": {
			{protoTCP, "10.0.0.53", 443, true}, {protoTCP, "10.0.0.54", 443, false}, {protoTCP, "192.0.2.1", 443, true}},
		"network: {egress: [{host: api.example.com, ports: [443/tcp]}]}\n": { // a private answer does not open the private network
			{protoTCP, "198.51.100.7", 443, true}, {protoTCP, "198.51.100.8", 443, false}, {protoTCP, "10.9.9.9", 443, false}},
		"network: {egress: [{cidr: 203.0.113.0/24}]}\n": {{protoUDP, "203.0.113.9", 53, true}, {protoTCP, "203.0.114.1", 53, false}},
		"network: {egress: [{cidr: 10.0.0.0/24}]}\n":    {{protoTCP, "10.0.0.1", 80, false}},
	} {
		p, err := load(t, body)
		if err != nil {
			t.Fatal(err)
		}
		pl := buildPlan(p, t.TempDir(), resolve)
		for _, x := range cases {
			if got := lookup(pl, x.proto, x.addr, x.port); got != x.want {
				t.Errorf("%s%d %s:%d = %v, want %v", body, x.proto, x.addr, x.port, got, x.want)
			}
		}
	}
}

func TestPathsFollowLinks(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"run/postgresql", "var", "usr/lib/pg/17/bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("/run", filepath.Join(root, "var/run"))
	os.WriteFile(filepath.Join(root, "usr/lib/pg/17/bin/postgres"), nil, 0o755)
	p := &Policy{Executables: []string{"/usr/lib/pg/*/bin/postgres"}, Writable: []string{"/var/run/postgresql", "/tmp/"}}
	pl := buildPlan(p, root, nil)
	for _, want := range []pathRule{{kindFile, "/run/postgresql"}, {kindFile, "/tmp"}, {kindExec, "/usr/lib/pg/17/bin/postgres"}} {
		if !pl.Paths[want] {
			t.Errorf("missing %v in %v", want, pl.Paths)
		}
	}
}

type fakeOut struct {
	log bool
	got chan Event
}

func (f *fakeOut) Name() string        { return "fake" }
func (f *fakeOut) IsLog() bool         { return f.log }
func (f *fakeOut) Send(ev Event) error { f.got <- ev; return nil }

func TestNotifyOffStillLogs(t *testing.T) {
	logOut, siem := &fakeOut{true, make(chan Event, 4)}, &fakeOut{false, make(chan Event, 4)}
	d := NewDispatcher(SevInfo, []Output{logOut, siem})
	ev := newEvent("detection", "x", SevHigh, "test", "quiet")
	ev.logOnly()
	d.Emit(ev)
	d.Emit(newEvent("detection", "x", SevHigh, "test", "loud"))
	d.Close(time.Second)
	if len(logOut.got) != 2 || len(siem.got) != 1 || (<-siem.got).Message != "loud" {
		t.Errorf("log got %d events (want 2), notification outputs %d (want 1)", len(logOut.got)+0, len(siem.got))
	}
}

func TestFalcoKind(t *testing.T) {
	for _, c := range []struct{ rule, tags, want string }{
		{"HardBase nginx Unexpected Egress", "hardbase,policy,network", kindNetwork},
		{"HardBase nginx Unexpected File Write", "hardbase,policy,filesystem", kindFile},
		{"HardBase Failed Exec", "hardbase,process", kindExec},
		{"HardBase Sensitive File Read", "hardbase,filesystem", ""}, // not covered by on_violation: always notified
		{"Some other rule", "network", ""},
	} {
		if got := falcoKind(c.rule, strings.Split(c.tags, ",")); got != c.want {
			t.Errorf("%s: %q, want %q", c.rule, got, c.want)
		}
	}
}

func TestLimiter(t *testing.T) {
	l, now := &limiter{max: 2}, time.Now()
	if !l.allow("a", now) || l.allow("a", now) || !l.allow("b", now) || l.allow("c", now) || l.allow("c", now) {
		t.Error("want each event once, and none beyond the limit")
	}
	if n := l.flush(now.Add(2 * time.Minute)); n != 3 {
		t.Errorf("held back %d, want 3", n)
	}
	if !l.allow("a", now) {
		t.Error("a new window must report again")
	}
}

func TestExited(t *testing.T) {
	if exited("self") {
		t.Error("a running process counts as exited")
	}
	if !exited("4194305") { // above the largest pid Linux hands out
		t.Error("a missing process counts as running")
	}
}
