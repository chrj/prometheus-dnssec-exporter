package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestExporterProcess invokes the real command entry point in a separate test
// process so its exit status and output can be checked without global flags.
func TestExporterProcess(t *testing.T) {
	if os.Getenv("DNSSEC_EXPORTER_TEST_PROCESS") != "1" {
		return
	}

	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			flag.CommandLine = flag.NewFlagSet("prometheus-dnssec-exporter", flag.ExitOnError)
			main()
			return
		}
	}
	t.Fatal("missing command arguments")
}

func exporterCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestExporterProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "DNSSEC_EXPORTER_TEST_PROCESS=1")
	return cmd
}

func configFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckConfiguration(t *testing.T) {
	// Holding the configured address proves a successful check never starts
	// the HTTP listener. The DNS addresses are loopback, not public resolvers.
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	valid := configFile(t, `[[keys]]
name = "test-key"
algorithm = "hmac-sha256"
secret = "dGVzdA=="
[[zones]]
zone = "example.org"
key = "test-key"
[[records]]
zone = "example.org"
record = "@"
type = "SOA"
[[records]]
zone = "example.org"
record = "www"
type = "A"
[[chains]]
zone = "example.org"
parent_servers = ["127.0.0.1:1"]
servers = ["127.0.0.1:1"]
`)
	invalidSyntax := configFile(t, "[[zones]\n")
	invalidType := configFile(t, `[[records]]
zone = "example.org"
record = "@"
type = "BOGUS"
`)
	unknownKey := configFile(t, `[[zones]]
zone = "example.org"
unknown = "typo"
`)
	invalidZone := configFile(t, `[[zones]]
zone = "example.org"
key = "missing"
`)

	for _, tc := range []struct {
		name, file, resolvers, want string
		ok                          bool
	}{
		{"valid", valid, "127.0.0.1:1", "configuration is valid", true},
		{"missing", filepath.Join(t.TempDir(), "missing"), "127.0.0.1:1", "open configuration file", false},
		{"syntax", invalidSyntax, "127.0.0.1:1", "parse configuration file", false},
		{"type", invalidType, "127.0.0.1:1", "unknown type", false},
		{"unknown key", unknownKey, "127.0.0.1:1", "unknown keys", false},
		{"missing TSIG key", invalidZone, "127.0.0.1:1", "no [[keys]] section defines", false},
		{"no resolvers", valid, ", ", "no resolvers configured", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			out, err := exporterCommand(ctx, "-check", "-config", tc.file, "-listen-address", listener.Addr().String(), "-resolvers", tc.resolvers).CombinedOutput()
			if (err == nil) != tc.ok || !strings.Contains(string(out), tc.want) || strings.Contains(string(out), "listening") || strings.Contains(string(out), "dGVzdA==") {
				t.Fatalf("check result: error=%v, output=%s", err, out)
			}
			if tc.ok && (!strings.Contains(string(out), "path=") || !strings.Contains(string(out), tc.file) ||
				!strings.Contains(string(out), "records=2 zones=1 chains=1")) {
				t.Fatalf("successful check did not identify the checked configuration: %s", out)
			}
		})
	}
}

func TestStartupBuildInfoAndZones(t *testing.T) {
	// Use local, refusing DNS targets for both records and transfers. Build
	// information must remain available even when all DNS checks fail.
	cfg := configFile(t, `[[records]]
zone = "example.org"
record = "@"
type = "SOA"
[[zones]]
zone = "example.org"
server = "127.0.0.1:1"
`)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exporterCommand(ctx, "-config", cfg, "-listen-address", addr, "-resolvers", "127.0.0.1:1", "-timeout", "200ms")
	logFile, err := os.Create(filepath.Join(t.TempDir(), "exporter.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logFile.Close() }()
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	client := &http.Client{Timeout: time.Second}
	var body []byte
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(scrapeTimeoutHeader, "1")
		resp, err := client.Do(req)
		if err == nil {
			body, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("scrape status=%d error=%v body=%s", resp.StatusCode, err, body)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("exporter did not start: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	want := fmt.Sprintf("dnssec_exporter_build_info{version=%q} 1", buildVersion())
	if strings.Count(string(body), "dnssec_exporter_build_info{") != 1 || !strings.Contains(string(body), want) {
		t.Errorf("expected exactly one build info metric %s", want)
	}
	if !strings.Contains(string(body), "dnssec_zone_transfer_success{") {
		t.Error("existing transfer metric is missing")
	}

	logs, err := os.ReadFile(logFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logs), "msg=listening") || !strings.Contains(string(logs), "records=1") || !strings.Contains(string(logs), "zones=1") || !strings.Contains(string(logs), "chains=0") {
		t.Errorf("unexpected startup log: %s", logs)
	}
}
