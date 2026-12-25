package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Output is one destination. Send returns an error on failure and the caller retries.
type Output interface {
	Name() string
	Send(Event) error
}

// Dispatcher keeps one queue per output so a slow destination never blocks the others.
type Dispatcher struct {
	minSev Severity
	queues []chan Event
	log    []bool // this output is the log, not a notification
	wg     sync.WaitGroup
}

func NewDispatcher(minSev Severity, outs []Output) *Dispatcher {
	d := &Dispatcher{minSev: minSev}
	for _, o := range outs {
		q := make(chan Event, 1024)
		d.queues = append(d.queues, q)
		l, ok := o.(interface{ IsLog() bool })
		d.log = append(d.log, ok && l.IsLog())
		d.wg.Add(1)
		go func(o Output, q chan Event) {
			defer d.wg.Done()
			for ev := range q {
				var err error
				for attempt := 0; attempt < 5; attempt++ {
					if err = o.Send(ev); err == nil {
						break
					}
					time.Sleep(time.Duration(1<<attempt) * 200 * time.Millisecond)
				}
				if err != nil {
					slog.Error("output failed, event dropped", "output", o.Name(), "type", ev.Type, "err", err)
				}
			}
		}(o, q)
	}
	return d
}

func (d *Dispatcher) Emit(ev Event) {
	if sevRank[ev.Severity] < sevRank[d.minSev] {
		return
	}
	for i, q := range d.queues {
		if ev.Notify != nil && !*ev.Notify && !d.log[i] {
			continue
		}
		select {
		case q <- ev:
		default:
			slog.Error("queue full, event dropped", "type", ev.Type)
		}
	}
}

// Close closes the queues and waits up to timeout for them to drain.
func (d *Dispatcher) Close(timeout time.Duration) {
	for _, q := range d.queues {
		close(q)
	}
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// ---- stdout (JSON Lines) for docker logs / log collectors. Always on ----

type stdoutOutput struct{ mu sync.Mutex }

func (o *stdoutOutput) Name() string { return "stdout" }
func (o *stdoutOutput) IsLog() bool  { return true }
func (o *stdoutOutput) Send(ev Event) error {
	b, _ := json.Marshal(ev)
	o.mu.Lock()
	defer o.mu.Unlock()
	_, err := fmt.Fprintln(os.Stdout, string(b))
	return err
}

// ---- syslog (RFC 5424 over UDP / TCP / TLS; TCP uses RFC 6587 octet counting) ----

type syslogOutput struct {
	scheme, addr string
	facility     int
	conn         net.Conn
}

var facilities = map[string]int{"kern": 0, "user": 1, "daemon": 3, "auth": 4, "authpriv": 10,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}

func newSyslogOutput(raw, facility string) (*syslogOutput, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("SYSLOG_ADDR must look like udp://host:514, tcp://host:514 or tls://host:6514: %q", raw)
	}
	switch u.Scheme {
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("unsupported syslog scheme %q", u.Scheme)
	}
	f, ok := facilities[facility]
	if !ok {
		f = facilities["local0"]
	}
	return &syslogOutput{scheme: u.Scheme, addr: u.Host, facility: f}, nil
}

func (o *syslogOutput) Name() string { return "syslog(" + o.scheme + "://" + o.addr + ")" }

func (o *syslogOutput) dial() (net.Conn, error) {
	switch o.scheme {
	case "tls":
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", o.addr, &tls.Config{MinVersion: tls.VersionTLS12})
	default:
		return net.DialTimeout(o.scheme, o.addr, 5*time.Second)
	}
}

// sdEscape escapes an RFC 5424 SD-PARAM value (" \ ]).
func sdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
}

func formatRFC5424(facility int, ev Event) string {
	pri := facility*8 + sevSyslog[ev.Severity]
	sd := fmt.Sprintf(`[hardbase@32473 class="%s" type="%s" severity="%s"`, sdEscape(ev.Class), sdEscape(ev.Type), ev.Severity)
	if ev.Rule != "" {
		sd += fmt.Sprintf(` rule="%s"`, sdEscape(ev.Rule))
	}
	if ev.Container != nil && ev.Container.Name != "" {
		sd += fmt.Sprintf(` container="%s"`, sdEscape(ev.Container.Name))
	}
	sd += "]"
	msgid := strings.ReplaceAll(ev.Type, " ", "_")
	if len(msgid) > 32 {
		msgid = msgid[:32]
	}
	body, _ := json.Marshal(ev)
	return fmt.Sprintf("<%d>1 %s %s hardbase-sentinel %d %s %s %s", pri, ev.Time, hostname, os.Getpid(), msgid, sd, body)
}

func (o *syslogOutput) Send(ev Event) error {
	if o.conn == nil {
		c, err := o.dial()
		if err != nil {
			return err
		}
		o.conn = c
	}
	msg := formatRFC5424(o.facility, ev)
	if o.scheme != "udp" {
		msg = fmt.Sprintf("%d %s", len(msg), msg)
	}
	_ = o.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(o.conn, msg); err != nil {
		o.conn.Close()
		o.conn = nil
		return err
	}
	return nil
}

// ---- Webhook (SIEM HTTP ingestion: raw JSON or Splunk HEC) ----

type webhookOutput struct {
	url, auth, format string
	client            *http.Client
}

func (o *webhookOutput) Name() string { return "webhook" }
func (o *webhookOutput) Send(ev Event) error {
	var payload any = ev
	if o.format == "splunk-hec" {
		payload = map[string]any{"event": ev, "sourcetype": "hardbase:sentinel", "host": ev.Host}
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, o.url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.auth != "" {
		req.Header.Set("Authorization", o.auth)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

// buildOutputs builds the outputs from environment variables.
func buildOutputs() ([]Output, error) {
	outs := []Output{&stdoutOutput{}}
	if a := os.Getenv("SYSLOG_ADDR"); a != "" {
		s, err := newSyslogOutput(a, envOr("SYSLOG_FACILITY", "local0"))
		if err != nil {
			return nil, err
		}
		outs = append(outs, s)
	}
	if u := os.Getenv("WEBHOOK_URL"); u != "" {
		outs = append(outs, &webhookOutput{url: u, auth: os.Getenv("WEBHOOK_AUTH"),
			format: envOr("WEBHOOK_FORMAT", "raw"), client: &http.Client{Timeout: 10 * time.Second}})
	}
	return outs, nil
}
