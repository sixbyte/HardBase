// hardbase-sentinel: the HardBase monitoring agent.
//
//	sentinel run          start monitoring (default): events of the enforcer and Falco to syslog / SIEM
//	sentinel test-event   send one synthetic detection and exit (checks the destinations)
//	sentinel receive      test receiver for syslog / webhook (prints what it receives)
//	sentinel status       print the security status of every running container (--json, or service names)
//	sentinel enforce      watch Docker (or -platform kubernetes), and report or block what leaves a service's policy (-mode observe | report | container | host)
//	sentinel policy       check service policies (policy.yaml), or turn them into Falco rules or Kubernetes NetworkPolicies
//	sentinel healthcheck  health check (for images without a shell)
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "run":
		err = run()
	case "test-event":
		err = testEvent()
	case "receive":
		err = receive()
	case "healthcheck":
		err = healthcheck()
	case "enforce":
		err = enforce(os.Args[2:])
	case "policy":
		err = policyCmd(os.Args[2:])
	case "status":
		err = status(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q (run | enforce | status | policy | test-event | receive | healthcheck)", cmd)
	}
	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	outs, err := buildOutputs()
	if err != nil {
		return err
	}
	d := NewDispatcher(parseSeverity(envOr("MIN_SEVERITY", "info")), outs)
	names := make([]string, 0, len(outs))
	for _, o := range outs {
		names = append(names, o.Name())
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	start := newEvent("agent", "agent.start", SevInfo, "sentinel", "HardBase sentinel started")
	start.Details = map[string]string{"outputs": strings.Join(names, ",")}
	d.Emit(start)

	// Endpoint for Falco alerts, and the health check
	mux := http.NewServeMux()
	mux.Handle("/falco", falcoHandler(d, cachedPolicies(5*time.Second, policyDirEnv)))
	mux.Handle("/enforcer", enforcerHandler(d))
	state := &stateStore{out: d, last: time.Now()}
	mux.Handle("/state", state)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	srv := &http.Server{Addr: envOr("SENTINEL_LISTEN", ":2801"), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http server", "err", err)
		}
	}()

	// The enforcer reads Docker and reports here; its silence is worth an alert
	go state.watch(ctx)

	// Heartbeat: lets the SIEM alert when sentinel goes silent
	hb, _ := time.ParseDuration(envOr("HEARTBEAT_INTERVAL", "1h"))
	if hb > 0 {
		go func() {
			t := time.NewTicker(hb)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					d.Emit(newEvent("agent", "agent.heartbeat", SevInfo, "sentinel", "sentinel is running"))
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	<-ctx.Done()
	d.Emit(newEvent("agent", "agent.stop", SevLow, "sentinel", "HardBase sentinel is stopping (monitoring stops)"))
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	d.Close(5 * time.Second)
	return nil
}

func testEvent() error {
	outs, err := buildOutputs()
	if err != nil {
		return err
	}
	d := NewDispatcher(SevInfo, outs)
	ev := newEvent("detection", "detection.test", SevHigh, "sentinel", "Test detection for checking log output (not a real threat)")
	ev.Rule = "test"
	d.Emit(ev)
	d.Close(10 * time.Second)
	return nil
}

// selfURL is where this container answers. SENTINEL_LISTEN is ":port", or "127.0.0.1:port" to
// accept connections of the same pod only.
func selfURL() string {
	a := envOr("SENTINEL_LISTEN", ":2801")
	return "http://127.0.0.1" + a[strings.LastIndex(a, ":"):]
}

func healthcheck() error {
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(selfURL() + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// receive is a test receiver: prints UDP/TCP syslog (:5514) and webhook (:8088) messages.
func receive() error {
	addr := envOr("RECEIVE_SYSLOG", ":5514")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			fmt.Printf("[syslog/udp] %s\n", buf[:n])
		}
	}()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go readOctetCounted(c)
		}
	}()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		fmt.Printf("[webhook] %s %s\n", r.Header.Get("Authorization"), b)
		w.WriteHeader(http.StatusNoContent)
	})
	fmt.Printf("receiver listening: syslog udp/tcp %s, webhook %s\n", addr, envOr("RECEIVE_HTTP", ":8088"))
	return http.ListenAndServe(envOr("RECEIVE_HTTP", ":8088"), nil)
}

// readOctetCounted reads RFC 6587 octet-counted frames ("LEN SP MSG").
func readOctetCounted(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		lenStr, err := r.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(lenStr))
		if err != nil || n <= 0 || n > 1<<20 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(r, msg); err != nil {
			return
		}
		fmt.Printf("[syslog/tcp] %s\n", msg)
	}
}
