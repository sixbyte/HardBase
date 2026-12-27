package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCgroupNames(t *testing.T) {
	id := strings.Repeat("a1", 32)
	uid := "05613cb4-2b73-4a96-b852-52a6d8a2b67e"
	for dir, want := range map[string][2]string{
		"/kubepods.slice/kubepods-pod05613cb4_2b73_4a96_b852_52a6d8a2b67e.slice/cri-containerd-" + id + ".scope": {id, uid},
		"/kubepods.slice/kubepods-pod05613cb4_2b73_4a96_b852_52a6d8a2b67e.slice/crio-" + id + ".scope":           {id, uid},
		"/kubepods/burstable/pod" + uid + "/" + id:                                                               {id, uid},
		"/kubepods.slice/kubepods-pod05613cb4_2b73_4a96_b852_52a6d8a2b67e.slice/crio-conmon-" + id + ".scope":    {"", ""},
		"/kubepods.slice/kubepods-pod05613cb4_2b73_4a96_b852_52a6d8a2b67e.slice":                                 {"", ""},
	} {
		if gid, guid := cgroupNames(dir); gid != want[0] || guid != want[1] {
			t.Errorf("%s: %q %q", dir, gid, guid)
		}
	}
}

func TestWatchCgroups(t *testing.T) {
	root := t.TempDir()
	c := func(n string) string { return "cri-containerd-" + strings.Repeat(n, 64) + ".scope" }
	mk := func(p ...string) string {
		d := filepath.Join(append([]string{root}, p...)...)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	mk("kubelet.slice", "kubepods.slice", "pod1.slice", c("0")) // runs already: not new
	found := make(chan string, 10)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- watchCgroups(ctx, root, func(d string) { found <- d }) }()
	time.Sleep(100 * time.Millisecond)
	seen := map[string]bool{} // a container may be reported twice, see watchCgroups
	next := func(want string) {
		t.Helper()
		for timeout := time.After(2 * time.Second); ; {
			select {
			case d := <-found:
				if seen[d] {
					continue
				}
				seen[d] = true
				if d != want {
					t.Errorf("found %s, want %s", d, want)
				}
			case <-timeout:
				t.Errorf("%s was not seen", want)
			}
			return
		}
	}
	mk("system.slice", c("9"))
	next(mk("kubelet.slice", "kubepods.slice", "pod1.slice", c("1")))
	next(mk("kubelet.slice", "kubepods.slice", "burst.slice", "pod2.slice", c("2"))) // the pod is new as well
	cancel()
	if err := <-done; err != nil {
		t.Errorf("end: %v", err)
	}
	for len(found) > 0 {
		if d := <-found; !seen[d] {
			t.Errorf("unexpected: %s", d)
		}
	}
}

func TestPodClaims(t *testing.T) {
	p := parsePod(t, podJSON("1", "", ""))
	if ci := p.claims("aaa", "redis"); ci == nil || ci.Kube.Container != "c" || ci.ID != "aaa" {
		t.Errorf("the redis container is not recognised: %+v", ci)
	}
	if ci := p.claims("aaa", "nginx"); ci != nil {
		t.Errorf("an image cannot claim a policy the pod does not name: %+v", ci)
	}
}
