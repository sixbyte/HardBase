package main

// Puts policies in force before a container starts. The API reports a start about a second late, but
// the container runtime creates the cgroup of a container and prepares its root directory first,
// and starts its program only when the kubelet asks in a second step. A new cgroup is seen here
// through inotify; the policy is chosen by the file /etc/hardbase/policy.yaml in the prepared root
// and accepted only if the pod's spec, known since the pod was scheduled, runs that image.
//
// This is a race that the enforcer normally wins, not a guarantee: nothing holds the container back.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	earlyEvery = 3 * time.Millisecond
	earlyWait  = 20 * time.Second // preparing the root may take a while (large volumes, slow disks)
	earlyKeep  = time.Minute      // how long a container may stay unknown to the API
)

var (
	containerDir = regexp.MustCompile(`(?:^|-)([0-9a-f]{64})(?:\.scope)?$`)
	podDir       = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})(?:\.slice)?$`)
)

// cgroupNames returns the container and the pod a cgroup directory belongs to, "" if it is no container.
func cgroupNames(dir string) (id, uid string) {
	base := filepath.Base(dir)
	m := containerDir.FindStringSubmatch(base)
	if m == nil || strings.Contains(base, "conmon") {
		return "", ""
	}
	if p := podDir.FindStringSubmatch(filepath.Base(filepath.Dir(dir))); p != nil {
		uid = strings.ReplaceAll(p[1], "_", "-")
	}
	return m[1], uid
}

// watchCgroups calls found for every container cgroup created below the pods' cgroup, until ctx ends.
// It may report one twice: created between the watch on its parent and the look into it, it is found by both.
func watchCgroups(ctx context.Context, root string, found func(dir string)) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify") // non-blocking, so that Close ends a Read
	defer f.Close()
	defer context.AfterFunc(ctx, func() { f.Close() })()

	dirs := map[int32]string{}
	// add watches dir and what is below it. What was created before the watch existed is found by looking.
	var add func(dir string, news bool)
	add = func(dir string, news bool) {
		if id, _ := cgroupNames(dir); id != "" {
			if news {
				found(dir)
			}
			return
		}
		wd, err := syscall.InotifyAddWatch(fd, dir, syscall.IN_CREATE|syscall.IN_ONLYDIR)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				slog.Error("cannot watch cgroup; policies of new containers there take effect about a second late", "dir", dir, "err", err)
			}
			return
		}
		dirs[int32(wd)] = dir
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			if e.IsDir() {
				add(filepath.Join(dir, e.Name()), news)
			}
		}
	}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && strings.Contains(d.Name(), "kubepods") {
			add(p, false)
			return filepath.SkipDir
		}
		return nil
	})
	if len(dirs) == 0 {
		return fmt.Errorf("no kubepods cgroup under %s", root)
	}

	buf := make([]byte, 64*1024)
	for {
		n, err := f.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for b := buf[:n]; len(b) >= syscall.SizeofInotifyEvent; {
			wd := int32(binary.NativeEndian.Uint32(b))
			mask := binary.NativeEndian.Uint32(b[4:])
			size := syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(b[12:]))
			if size > len(b) {
				break
			}
			name := cstr(b[syscall.SizeofInotifyEvent:size])
			b = b[size:]
			switch dir := dirs[wd]; {
			case mask&syscall.IN_Q_OVERFLOW != 0:
				slog.Error("too many new cgroups at once; the policies of some containers take effect about a second late")
			case mask&syscall.IN_IGNORED != 0: // the directory is gone
				delete(dirs, wd)
			case dir != "" && mask&syscall.IN_ISDIR != 0:
				add(filepath.Join(dir, name), true)
			}
		}
	}
}

// imagePolicyName reads which policy the image in a prepared root says it follows.
func imagePolicyName(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "etc/hardbase/policy.yaml"))
	if err != nil {
		return ""
	}
	var p struct {
		Image string `yaml:"image"`
	}
	yaml.Unmarshal(b, &p)
	return p.Image
}

// prepared waits until the runtime has set up the root of a new container, and describes the
// container. It returns nil if the container runs no image with a policy, or ended.
func (c *KubeClient) prepared(ctx context.Context, dir string, hostNS uint32) *containerInfo {
	id, uid := cgroupNames(dir)
	if uid == "" {
		return nil
	}
	for end := time.Now().Add(earlyWait); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(earlyEvery) {
		pid := firstPid(dir)
		if pid == 0 {
			if _, err := os.Stat(dir); err != nil {
				return nil
			}
			continue
		}
		// The runtime's process first uses the node's root and mounts, then moves into the new root
		proc := fmt.Sprintf("/proc/%d", pid)
		if ns := nsInum(proc + "/ns/mnt"); ns == 0 || ns == hostNS || sameRoot(proc) {
			continue
		}
		policy := imagePolicyName(proc + "/root")
		if policy == "" {
			return nil
		}
		c.mu.Lock()
		p := c.pods[uid]
		c.mu.Unlock()
		if p == nil { // the watch has not delivered the pod yet
			continue
		}
		ci := p.claims(id, policy)
		if ci != nil {
			ci.State.Pid, ci.cgroup = pid, dir
		}
		return ci
	}
	return nil
}

// sameRoot reports whether a process still has the root directory of the node.
func sameRoot(proc string) bool {
	a, err1 := os.Stat(proc + "/root")
	b, err2 := os.Stat("/proc/1/root")
	return err1 != nil || err2 != nil || os.SameFile(a, b)
}

// claims finds the container of the pod whose image follows the named policy.
func (p *pod) claims(id, policy string) *containerInfo {
	for _, l := range [][]podContainer{p.Spec.Containers, p.Spec.InitContainers, p.Spec.EphemeralContainers} {
		for _, c := range l {
			if imageName(c.Image) == policy {
				return p.container(id, c.Name)
			}
		}
	}
	return nil
}

// early puts the policy of new containers in force before the API knows them.
func (e *Enforcer) early(ctx context.Context, c *KubeClient) {
	for ctx.Err() == nil {
		err := watchCgroups(ctx, c.cgroups, func(dir string) {
			go func() {
				ci := c.prepared(ctx, dir, e.hostNS)
				if ci == nil {
					return
				}
				e.mu.Lock()
				defer e.mu.Unlock()
				if e.targets[ci.ID] != nil {
					return
				}
				if err := e.apply(ci); err != nil {
					e.failed(ci.ID, err)
				} else if t := e.targets[ci.ID]; t != nil {
					t.early = time.Now()
				}
			}()
		})
		if err != nil {
			slog.Error("cannot watch for new containers; their policies take effect about a second late", "err", err)
			select {
			case <-time.After(reconcileEvery):
			case <-ctx.Done():
			}
		}
	}
}
