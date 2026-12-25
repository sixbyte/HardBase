package main

import (
	"os"
	"time"
)

// Severity of an event, mapped to syslog severity and OCSF severity_id.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

var sevRank = map[Severity]int{SevInfo: 1, SevLow: 2, SevMedium: 3, SevHigh: 4, SevCritical: 5}

// syslog severity (RFC 5424): 2=crit 3=err 4=warning 5=notice 6=info
var sevSyslog = map[Severity]int{SevInfo: 6, SevLow: 5, SevMedium: 4, SevHigh: 3, SevCritical: 2}

func parseSeverity(s string) Severity {
	if _, ok := sevRank[Severity(s)]; ok {
		return Severity(s)
	}
	return SevInfo
}

// Event is the common format for every output (JSON modelled on OCSF).
type Event struct {
	Time       string            `json:"time"`
	Product    string            `json:"product"`
	Version    string            `json:"version"`
	Host       string            `json:"host"`
	Class      string            `json:"class"` // container_lifecycle | detection | agent
	Type       string            `json:"type"`  // e.g. container.start, detection.container_exec, agent.heartbeat
	Severity   Severity          `json:"severity"`
	SeverityID int               `json:"severity_id"`
	Source     string            `json:"source"` // docker | kubernetes | falco | sentinel | enforcer
	Rule       string            `json:"rule,omitempty"`
	Message    string            `json:"message"`
	Container  *ContainerRef     `json:"container,omitempty"`
	Process    *ProcessRef       `json:"process,omitempty"`
	Details    map[string]string `json:"details,omitempty"`
	// Notify is false when the policy turns notifications off: the event is only written to the log (stdout).
	Notify *bool `json:"notify,omitempty"`
}

// logOnly keeps an event out of syslog and the webhook.
func (e *Event) logOnly() { f := false; e.Notify = &f }

type ContainerRef struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Image   string `json:"image,omitempty"`
	Service string `json:"service,omitempty"`
	Project string `json:"project,omitempty"`
	// Kubernetes only; Service is then the label app.kubernetes.io/name
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
}

type ProcessRef struct {
	Cmdline string `json:"cmdline,omitempty"`
	User    string `json:"user,omitempty"`
}

const version = "0.1.0"

var hostname = func() string {
	if h := os.Getenv("SENTINEL_HOST"); h != "" {
		return h
	}
	h, _ := os.Hostname()
	return h
}()

func newEvent(class, typ string, sev Severity, source, msg string) Event {
	return Event{
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
		Product:    "hardbase-sentinel",
		Version:    version,
		Host:       hostname,
		Class:      class,
		Type:       typ,
		Severity:   sev,
		SeverityID: sevRank[sev],
		Source:     source,
		Message:    msg,
	}
}
