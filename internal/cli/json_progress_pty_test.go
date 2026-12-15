//go:build darwin || linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONProgressSuppressesTerminalProgress(t *testing.T) {
	t.Setenv("TERM", "xterm")
	root := lintFixture(t, 12)
	const prefix = "ENVSCOUT_PROGRESS "
	for _, oscMode := range []string{"7501", "auto"} {
		t.Run(oscMode, func(t *testing.T) {
			master, slave := progressPTY(t)
			cmd := New()
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(slave)
			cmd.SetIn(slave) // In auto mode, a terminal stdin would allow an OSC probe.
			cmd.SetArgs([]string{"--progress=json", "lint", root, "--osc-progress", oscMode, "--fail-on", "none", "--rule", "ENV001"})
			if err := cmd.ExecuteContext(context.Background()); ExitCode(err) != 0 {
				t.Fatalf("lint exit code = %d: %v", ExitCode(err), err)
			}
			if report := stdout.String(); !strings.HasPrefix(report, "Lint | ") || !strings.Contains(report, "ENV001") || strings.Contains(report, prefix) {
				t.Fatalf("stdout must contain only the text lint report: %q", report)
			}
			transcript := oscPTYTranscript(t, master, slave)
			if strings.Contains(transcript, "\x1b") || !strings.HasSuffix(transcript, "\n") {
				t.Fatalf("stderr must contain newline-terminated progress with no terminal escapes: %q", transcript)
			}
			for i, line := range strings.Split(strings.TrimSuffix(transcript, "\n"), "\n") {
				var event struct {
					Version int    `json:"v"`
					Phase   string `json:"phase"`
				}
				if !strings.HasPrefix(line, prefix) || json.Unmarshal([]byte(strings.TrimPrefix(line, prefix)), &event) != nil || event.Version != 1 || event.Phase == "" {
					t.Fatalf("stderr line %d is not a v1 progress record: %q", i+1, line)
				}
				if i == 0 && event.Phase != "discovery" {
					t.Fatalf("first progress record must be discovery: %q", line)
				}
			}
		})
	}
}
