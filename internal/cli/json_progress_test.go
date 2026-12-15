package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/conda-incubator/envscout/internal/testimage"
)

func TestJSONProgressCommands(t *testing.T) {
	contracts := loadJSONContracts(t)
	progressContract := jsonContract(t, contracts, "progress")
	root := lintFixture(t, 12)
	archive := testimage.Archive(t, []testimage.Entry{
		{Name: "opt/env/conda-meta/python.json", Data: canonicalPrefixRecord("python", "3.12", "0")},
	})
	partial := testimage.Archive(t, []testimage.Entry{
		{Name: "env/conda-meta/demo.json", Data: canonicalPrefixRecord("demo", "1", "0")},
		{Name: "env/conda-meta/history", Type: tar.TypeSymlink, Link: "demo.json"},
	})
	const (
		load         = `{"v":1,"phase":"load","completed":null,"total":null}`
		find         = `{"v":1,"phase":"discovery","completed":null,"total":null}`
		sbomStart    = `{"v":1,"phase":"sbom","completed":0,"total":1}`
		sbomEnd      = `{"v":1,"phase":"sbom","completed":1,"total":1}`
		inspectStart = `{"v":1,"phase":"inspection","completed":0,"total":1}`
		inspectEnd   = `{"v":1,"phase":"inspection","completed":1,"total":1}`
		evaluate     = `{"v":1,"phase":"evaluation","completed":null,"total":null}`
	)
	for _, tc := range []struct {
		name, source, schema string
		args                 []string
		code                 int
		events               []string
	}{
		{"find", "dir", "find", []string{"find", root}, 0, []string{find}},
		{"scan", "dir", "scan", []string{"scan", root}, 0, []string{find, sbomStart, sbomEnd}},
		{"lint finding", "dir", "lint", []string{"lint", root, "--rule", "ENV001", "--fail-on", "info"}, 1, []string{find, inspectStart, inspectEnd, evaluate}},
		{"image find", "oci-archive", "oci", []string{"find", archive}, 0, []string{load, find}},
		{"image find with warning", "oci-archive", "oci", []string{"find", partial}, 1, []string{load, find}},
		{"image scan", "oci-archive", "oci", []string{"scan", archive}, 0, []string{load, find, sbomStart, sbomEnd}},
		{"image lint", "oci-archive", "lint", []string{"lint", archive, "--fail-on", "none"}, 0, []string{load, inspectStart, inspectEnd, evaluate}},
		{"list rules", "dir", "lint-rules", []string{"lint", "--list-rules"}, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contract := jsonContract(t, contracts, tc.schema)
			args := append([]string{"--format", "json"}, tc.args...)
			if tc.source == "oci-archive" {
				args = append(args, "--source", tc.source, "--platform", "linux/amd64")
			}
			var dir string
			if tc.args[0] == "scan" {
				dir = t.TempDir()
				args = append(args, "--output-dir", dir)
				// Seed an SBOM, then verify the pre-existing path stays read-only with progress.
				written, _, err := runCLI(t, context.Background(), args...)
				if err != nil {
					t.Fatal(err)
				}
				assertJSONContract(t, contract, written)
			}
			before := readProgressTestSBOM(t, dir)
			plain, diagnostics, err := runCLI(t, context.Background(), args...)
			if ExitCode(err) != tc.code || !json.Valid([]byte(plain)) || strings.Contains(diagnostics, "ENVSCOUT_PROGRESS ") {
				t.Fatalf("unexpected baseline: %v\nstdout=%s\nstderr=%s", err, plain, diagnostics)
			}
			assertJSONContract(t, contract, plain)
			if tc.name == "image find with warning" && !strings.HasPrefix(diagnostics, "discovery incomplete:") {
				t.Fatalf("expected a real diagnostic: %q", diagnostics)
			}
			if tc.name == "find" {
				args = append([]string{"--progress=json"}, args...)
			} else {
				args = append(args, "--progress=json")
			}
			out, stderr, err := runCLI(t, context.Background(), args...)
			if ExitCode(err) != tc.code || !json.Valid([]byte(out)) || !reflect.DeepEqual(withoutProgressTestTiming(t, plain), withoutProgressTestTiming(t, out)) {
				t.Fatalf("progress changed report or exit code: %v\nstdout=%s\nstderr=%s", err, out, stderr)
			}
			assertJSONContract(t, contract, out)
			var events, other []string
			for line := range strings.Lines(stderr) {
				if payload, ok := strings.CutPrefix(line, "ENVSCOUT_PROGRESS "); ok {
					assertJSONContract(t, progressContract, payload)
					events = append(events, strings.TrimSuffix(payload, "\n"))
				} else {
					other = append(other, line)
				}
			}
			if !reflect.DeepEqual(events, tc.events) || strings.Join(other, "") != diagnostics || strings.ContainsRune(stderr, '\x1b') {
				t.Fatalf("unexpected stderr: %q, want progress %v and diagnostics %q", stderr, tc.events, diagnostics)
			}
			if !bytes.Equal(before, readProgressTestSBOM(t, dir)) {
				t.Fatal("progress changed the pre-existing SBOM")
			}
		})
	}
}

func TestJSONProgressWriteFailurePreservesLintResult(t *testing.T) {
	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(failingWriter{})
	cmd.SetArgs([]string{"--progress=json", "--format=json", "lint", lintFixture(t, 12), "--rule", "ENV001", "--fail-on=info"})
	if err := cmd.Execute(); ExitCode(err) != 1 || ShouldPrintError(err) || !json.Valid(out.Bytes()) {
		t.Fatalf("progress write failure changed lint outcome: %v, stdout=%s", err, out.String())
	}
}

func readProgressTestSBOM(t *testing.T, dir string) []byte {
	t.Helper()
	if dir == "" {
		return nil
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one SBOM in %s: %v %v", dir, files, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if err != nil || !json.Valid(data) {
		t.Fatalf("invalid SBOM: %v", err)
	}
	return data
}

func withoutProgressTestTiming(t *testing.T, text string) any {
	t.Helper()
	var report any
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatal(err)
	}
	if obj, ok := report.(map[string]any); ok {
		for _, key := range []string{"started_at", "evaluated_at", "total_duration_ns", "discovery_duration_ns", "load_duration_ns"} {
			delete(obj, key)
		}
		if observations, ok := obj["observations"].([]any); ok {
			for _, observation := range observations {
				delete(observation.(map[string]any), "duration_ns")
			}
		}
	}
	return report
}
