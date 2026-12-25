package main

import (
	"strings"
	"testing"
)

func TestManagedImage(t *testing.T) {
	// The default of a compose.yaml from before the registry path changed
	old := []string{"hardbase/", "ghcr.io/sixbyte/secureos/"}
	for image, want := range map[string]bool{
		"hardbase/nginx:dev":                   true,
		"ghcr.io/sixbyte/hardbase/nginx:abc":   true,
		"ghcr.io/sixbyte/secureos/nginx:abc":   true,
		"ghcr.io/fork/hardbase/nginx@sha256:0": true,
		"nginx:stable":                         false,
		"ghcr.io/sixbyte/other/nginx":          false,
		"example/nothardbase/nginx":            false,
	} {
		for _, prefixes := range [][]string{old, {""}} {
			if got := managedImage(prefixes, image); got != want {
				t.Errorf("managedImage(%q, %q) = %v, want %v", prefixes, image, got, want)
			}
		}
	}
	if !managedImage([]string{"registry.example/apps/"}, "registry.example/apps/web:1") {
		t.Error("a prefix from HARDBASE_IMAGE_PREFIXES is not managed")
	}
}

func TestFalcoRulesMatchBothRegistryPaths(t *testing.T) {
	rules := generateFalco([]*Policy{{Image: "nginx", Source: "services/nginx/policy.yaml"}})
	for _, want := range []string{"/hardbase/nginx", "/secureos/nginx"} {
		if !strings.Contains(rules, want) {
			t.Errorf("generated rules do not match images under %s", want)
		}
	}
}
