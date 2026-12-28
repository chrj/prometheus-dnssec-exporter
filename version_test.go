package main

import (
	"runtime/debug"
	"testing"
)

func TestVersionOf(t *testing.T) {
	built := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: version}}
	}

	for name, tt := range map[string]struct {
		set  string
		info *debug.BuildInfo
		want string
	}{
		"go install":     {"", built("v1.2.3"), "v1.2.3"},
		"ldflags win":    {"v1.2.4", built("v1.2.3"), "v1.2.4"},
		"local build":    {"", built("(devel)"), "dev"},
		"no version":     {"", built(""), "dev"},
		"no information": {"", nil, "dev"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := versionOf(tt.set, tt.info); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
