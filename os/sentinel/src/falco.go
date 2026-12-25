package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// falcoAlert is the payload of Falco http_output (json_output: true).
type falcoAlert struct {
	Output       string         `json:"output"`
	Priority     string         `json:"priority"`
	Rule         string         `json:"rule"`
	Time         string         `json:"time"`
	Tags         []string       `json:"tags"`
	OutputFields map[string]any `json:"output_fields"`
}

var falcoSeverity = map[string]Severity{
	"emergency": SevCritical, "alert": SevCritical, "critical": SevCritical,
	"error": SevHigh, "warning": SevMedium, "notice": SevLow, "informational": SevInfo, "debug": SevInfo,
}

// falcoHandler receives Falco alerts and re-emits them in the common format.
func falcoHandler(out *Dispatcher, policies func() map[string]*Policy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var a falcoAlert
		if err := json.Unmarshal(body, &a); err != nil || a.Rule == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sev, ok := falcoSeverity[strings.ToLower(a.Priority)]
		if !ok {
			sev = SevMedium
		}
		ev := newEvent("detection", "detection.runtime", sev, "falco", a.Rule+": "+strings.TrimSpace(a.Output))
		ev.Rule = a.Rule
		f := func(k string) string {
			if v, ok := a.OutputFields[k]; ok && v != nil {
				return fmt.Sprint(v)
			}
			return ""
		}
		if f("container.id") == "host" {
			// Falco's own rules also cover processes outside containers. HardBase watches containers only.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		ev.Container = &ContainerRef{ID: f("container.id"), Name: f("container.name"), Image: f("container.image.repository")}
		ev.Process = &ProcessRef{Cmdline: f("proc.cmdline"), User: f("user.name")}
		ev.Details = map[string]string{"falco_time": a.Time, "tags": strings.Join(a.Tags, ",")}
		for k, v := range a.OutputFields {
			if strings.HasPrefix(k, "fd.") || strings.HasPrefix(k, "evt.") {
				ev.Details[k] = fmt.Sprint(v)
			}
		}
		// `notify: false` in policy.yaml applies to Falco's view of the same violation too
		if kind := falcoKind(a.Rule, a.Tags); kind != "" {
			if p := policyFor(policies(), ev.Container.Image); p != nil && !p.OnViolation.of(kind).notifies() {
				ev.logOnly()
			}
		}
		out.Emit(ev)
		w.WriteHeader(http.StatusNoContent)
	})
}
