// Test program for the enforcer. It does, from inside its own process, things its policy.yaml
// allows and things it does not, and prints how each one ended. No shell or exploit is involved:
// the kernel checks see the same system calls whoever makes them.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func result(name string, err error) {
	r := "ok"
	var no syscall.Errno
	if errors.As(err, &no) {
		r = map[syscall.Errno]string{syscall.EPERM: "EPERM", syscall.EROFS: "EROFS", syscall.ENOENT: "ENOENT", syscall.EACCES: "EACCES"}[no]
		if r == "" {
			r = "other"
		}
	} else if err != nil {
		r = "other"
	}
	fmt.Printf("%s=%s\n", name, r)
}

func dial(network, addr string) error {
	c, err := net.DialTimeout(network, addr, time.Second)
	if err == nil {
		c.Close()
	}
	return err
}

func main() {
	if len(os.Args) > 1 { // started by exec-listed / exec-unlisted
		return
	}
	delay, _ := time.ParseDuration(os.Getenv("DELAY")) // the policy is in force shortly after the start event
	time.Sleep(delay)

	result("exec-listed", exec.Command("/app/probe", "noop").Run())
	result("exec-unlisted", exec.Command("/app/extra", "noop").Run())
	result("exec-missing", exec.Command("/bin/sh", "-c", "id").Run())

	w := func(p string) error { return os.WriteFile(p, []byte("x"), 0o600) }
	result("write-listed", w("/tmp/file"))
	result("write-unlisted", w("/data/file"))
	result("write-readonly", w("/etc/file"))
	result("mkdir-unlisted", os.Mkdir("/data/dir", 0o700))
	result("symlink-unlisted", os.Symlink("/tmp/file", "/data/link"))
	result("write-dev", w("/dev/null"))
	result("reopen-proc-fd", func() error { // what nginx does with /dev/stdout, on a name the kernel has not cached
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		defer r.Close()
		defer w.Close()
		f, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", w.Fd()), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err == nil {
			f.Close()
		}
		return err
	}())

	peer := os.Getenv("PEER")
	result("connect-loopback", func() error {
		l, err := net.Listen("tcp", ":8080")
		if err != nil {
			return err
		}
		defer l.Close()
		return dial("tcp", "127.0.0.1:8080")
	}())
	result("connect-listed", dial("tcp", peer+":8088"))
	result("connect-unlisted", dial("tcp", peer+":5514"))
	result("connect-internet", dial("tcp", "192.0.2.1:443"))
	result("udp-unlisted", func() error {
		c, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53})
		return err
	}())
	result("listen-unlisted", func() error {
		l, err := net.Listen("tcp", ":9999")
		if err == nil {
			l.Close()
		}
		return err
	}())
	result("icmp-socket", func() error {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
		if err == nil {
			syscall.Close(fd)
		}
		return err
	}())
	fmt.Println("done")
	time.Sleep(3 * time.Second)
}
