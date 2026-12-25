package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Falco's own rules also fire for processes on the server itself; those are out of scope.
func TestFalcoContainersOnly(t *testing.T) {
	d, ch := memDispatcher()
	h := falcoHandler(d, func() map[string]*Policy { return nil })
	for _, id := range []string{"host", "0123456789ab"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/falco", strings.NewReader(
			`{"rule":"Read sensitive file untrusted","priority":"Warning","output":"x","output_fields":{"container.id":"`+id+`"}}`)))
		if w.Code != 204 {
			t.Errorf("%s: status %d", id, w.Code)
		}
	}
	if ev := <-ch; ev.Container.ID != "0123456789ab" {
		t.Errorf("reported an alert of %q", ev.Container.ID)
	}
}
