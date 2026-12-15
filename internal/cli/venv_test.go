package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func venvFixture(t *testing.T, root, name string, populated bool) string {
	t.Helper()
	prefix := filepath.Join(root, name)
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "pyvenv.cfg"), []byte("home = /base/python\ninclude-system-site-packages = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if populated {
		metadata := filepath.Join(prefix, "lib/python3.13/site-packages/demo-1.dist-info")
		if err := os.MkdirAll(metadata, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(metadata, "METADATA"), []byte("Metadata-Version: 2.1\nName: demo\nVersion: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return prefix
}

func TestFindVirtualenvKinds(t *testing.T) {
	root := t.TempDir()
	venvFixture(t, root, "arbitrary-name", false)
	for _, format := range []string{"json", "text"} {
		cmd := New()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"find", "--format", format, root})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if format == "json" {
			var report struct {
				Environments []struct {
					Kind     string `json:"kind"`
					Revision *int   `json:"revision"`
				} `json:"environments"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Environments) != 1 || report.Environments[0].Kind != "venv" || report.Environments[0].Revision != nil {
				t.Fatalf("marker-backed virtualenv must have a kind but no conda revision: %s", out.String())
			}
		} else if !strings.Contains(out.String(), "TYPE") || !strings.Contains(out.String(), "venv") || !strings.Contains(out.String(), "arbitrary-name") || strings.Contains(out.String(), "?") {
			t.Fatalf("text output must distinguish a virtualenv without an unknown conda revision: %s", out.String())
		}
	}
}

func TestFindPythonMetadataJSON(t *testing.T) {
	const version = "3.13.1"
	const oversize = 64 << 10
	root := t.TempDir()
	base := filepath.Join(root, "outside", "python")
	venvExe, condaExe, site := "bin/python", "bin/python", "lib/python3.13/site-packages"
	if runtime.GOOS == "windows" {
		venvExe, condaExe, site = "Scripts/python.exe", "python.exe", "Lib/site-packages"
	}
	write := func(t *testing.T, prefix, path, contents string) string {
		t.Helper()
		name := filepath.Join(prefix, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(contents), 0o755); err != nil {
			t.Fatal(err)
		}
		return name
	}
	for _, tc := range []struct {
		name, marker, contents, executable string
		wantVersion, wantBase              string
	}{
		{"malformed venv", "pyvenv.cfg", "version = unknown\n", "", "", ""},
		{"oversized venv", "pyvenv.cfg", "version = " + version + "\n#" + strings.Repeat("x", oversize), "", "", ""},
		{"venv without base or paths", "pyvenv.cfg", "version = " + version + "\nhome = relative\n", "", version, ""},
		{"venv with paths", "pyvenv.cfg", "version = " + version + "\nexecutable = " + base + "\n", venvExe, version, base},
		{"uv metadata", "pyvenv.cfg", "home = " + filepath.Dir(base) + "\nimplementation = CPython\nuv = 0.13.13\nversion_info = " + version + "\ninclude-system-site-packages = false\n", "", version, ""},
		{"virtualenv metadata", "pyvenv.cfg", "version_info = " + version + ".final.0\r\nbase-executable = " + base + "\r\n", "", version, base},
		{"malformed conda version", "conda-meta/python.json", canonicalPrefixRecord("python", "unknown", "0"), "", "", ""},
		{"invalid conda record", "conda-meta/python-3.13.1-0.json", `{"name":"python","version":"3.13.1"}`, "", "", ""},
		{"conda record name mismatch", "conda-meta/python-3.13.1-0.json", canonicalPrefixRecord("zlib", version, "0"), "", "", ""},
		{"python-free conda", "conda-meta/zlib.json", canonicalPrefixRecord("zlib", "1.3.2", "0"), "", "", ""},
		{"conda with paths", "conda-meta/python-3.13.1-0.json", canonicalPrefixRecord("python", version, "0"), condaExe, version, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := filepath.Join(root, tc.name)
			write(t, prefix, tc.marker, tc.contents)
			exePath, sitePath := "", ""
			if tc.executable != "" {
				exePath = write(t, prefix, tc.executable, "not an executable program")
				sitePath = filepath.Dir(write(t, prefix, site+"/fixture", ""))
			}
			cmd := New()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"find", "--format", "json", prefix})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("find: %v", err)
			}
			var report struct {
				Environments []map[string]json.RawMessage `json:"environments"`
				Issues       []json.RawMessage            `json:"issues"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Environments) != 1 || len(report.Issues) != 0 {
				t.Fatalf("optional metadata must not change discovery: %v\n%s", err, out.String())
			}
			assertPythonMetadataJSON(t, report.Environments[0], map[string]string{
				"path": prefix, "version": tc.wantVersion, "base": tc.wantBase, "executable": exePath, "sitePackages": sitePath,
			})
		})
	}
}

func assertPythonMetadataJSON(t *testing.T, env map[string]json.RawMessage, fields map[string]string) {
	t.Helper()
	if _, ok := env["prefix"]; ok || string(env["revision"]) != "null" {
		t.Fatalf("want no duplicate prefix and an explicit revision: null, got %v", env)
	}
	for key, want := range fields {
		if want == "" {
			if _, exists := env[key]; exists {
				t.Errorf("unknown %s should be absent, got %s", key, env[key])
			}
			continue
		}
		var got string
		if err := json.Unmarshal(env[key], &got); err != nil || got != want {
			t.Errorf("%s = %q, want %q (%v)", key, got, want, err)
		}
	}
}

func TestFindSitePackagesWithoutVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX site-packages paths include the Python version")
	}
	prefix := venvFixture(t, t.TempDir(), "venv", false)
	first := filepath.Join(prefix, "lib", "python3.13", "site-packages")
	second := filepath.Join(prefix, "lib64", "python3.14t", "site-packages")
	for _, tc := range []struct{ path, want string }{{first, first}, {second, ""}} {
		if err := os.MkdirAll(tc.path, 0o755); err != nil {
			t.Fatal(err)
		}
		out, _, err := runCLI(t, context.Background(), "find", "--format=json", prefix)
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Environments []map[string]json.RawMessage `json:"environments"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Environments) != 1 {
			t.Fatalf("unexpected find report: %v\n%s", err, out)
		}
		assertPythonMetadataJSON(t, report.Environments[0], map[string]string{"sitePackages": tc.want, "version": ""})
	}
}

func TestLocalCommandsDoNotLaunchPython(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture is a POSIX launcher")
	}
	prefix := venvFixture(t, t.TempDir(), "venv", false)
	launcher := filepath.Join(prefix, "bin", "python")
	if err := os.Mkdir(filepath.Dir(launcher), 0o755); err != nil {
		t.Fatal(err)
	}
	const script = "#!/bin/sh\nprintf started > \"$0.started\"\n"
	if err := os.WriteFile(launcher, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"find", "scan"} {
		t.Run(command, func(t *testing.T) {
			cmd := New()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			args := []string{command, "--format", "json", prefix}
			if command == "scan" {
				args = append(args, "--output-dir", t.TempDir())
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			if _, statErr := os.Lstat(launcher + ".started"); !os.IsNotExist(statErr) {
				t.Fatalf("launcher was run or its directory was unreadable: %v", statErr)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestScanVirtualenvAndEmptyVirtualenv(t *testing.T) {
	contract := jsonContract(t, loadJSONContracts(t), "scan")
	root := t.TempDir()
	installed := venvFixture(t, root, "installed", true)
	empty := venvFixture(t, root, "empty", false)
	if err := os.WriteFile(filepath.Join(installed, "pyvenv.cfg"), []byte("version = 3.13.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text"} {
		cmd := New()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"scan", "--format", format, "--output-dir", t.TempDir(), root})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("empty and installed virtualenvs should scan successfully: %v\n%s", err, out.String())
		}
		if format == "text" {
			if !strings.Contains(out.String(), "2 environments found, 2 SBOMs written") || !strings.Contains(out.String(), "installed  (venv)") || strings.Contains(out.String(), "revision ?") {
				t.Fatalf("virtualenv scan must not claim conda state: %s", out.String())
			}
			continue
		}
		assertJSONContract(t, contract, out.String())
		var report struct {
			Status    string `json:"status"`
			Discovery struct {
				Environments []map[string]json.RawMessage `json:"environments"`
			} `json:"discovery"`
			Observations []struct {
				Environment map[string]json.RawMessage `json:"environment"`
				Result      struct {
					Path   string `json:"path"`
					Conda  int    `json:"conda"`
					Python int    `json:"python_installed"`
				} `json:"result"`
			} `json:"observations"`
		}
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Status != "complete" || len(report.Discovery.Environments) != 2 || len(report.Observations) != 2 {
			t.Fatalf("expected two valid SBOM observations: %s", out.String())
		}
		python := 0
		for i, observation := range report.Observations {
			if _, ok := observation.Environment["has_associated_lockfile"]; ok {
				t.Fatalf("find lockfile association leaked into scan: %s", out.String())
			}
			if string(observation.Environment["kind"]) != `"venv"` || observation.Result.Conda != 0 {
				t.Fatalf("wrong virtualenv scan identity: %s", out.String())
			}
			if !maps.EqualFunc(observation.Environment, report.Discovery.Environments[i], func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }) {
				t.Fatalf("scan observation must carry the same metadata as discovery: %s", out.String())
			}
			wantPath, wantVersion := empty, ""
			if observation.Result.Python == 1 {
				wantPath, wantVersion = installed, "3.13.1"
			}
			assertPythonMetadataJSON(t, observation.Environment, map[string]string{"path": wantPath, "version": wantVersion})
			python += observation.Result.Python
			data, err := os.ReadFile(observation.Result.Path)
			var bom struct {
				Format string `json:"bomFormat"`
			}
			if err != nil || json.Unmarshal(data, &bom) != nil || bom.Format != "CycloneDX" {
				t.Fatalf("expected a CycloneDX SBOM at %s: %v", observation.Result.Path, err)
			}
		}
		if python != 1 {
			t.Fatalf("installed package metadata must be cataloged, while an empty venv stays valid: %s", out.String())
		}
	}
}

func TestMixedEnvironmentLintKeepsCondaFindings(t *testing.T) {
	root := t.TempDir()
	venvFixture(t, root, ".venv", true)
	meta := filepath.Join(root, "conda", "conda-meta")
	if err := os.MkdirAll(meta, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(meta, "certifi.json"), []byte(canonicalPrefixRecord("certifi", "2026.7.22", "0")), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"lint", "--rule", "ENV013", "--format", "json", root})
	err := cmd.Execute()
	if ExitCode(err) != 1 {
		t.Fatalf("mixed virtualenv lint must keep the conda warning without an unsupported issue: %v\n%s", err, out.String())
	}
	var report struct {
		Status   string `json:"status"`
		Findings []struct {
			Rule string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "completed" || len(report.Findings) != 1 || report.Findings[0].Rule != "ENV013" {
		t.Fatalf("virtualenv must not erase supported conda evidence: %s", out.String())
	}
}

func TestLintENV013VirtualenvCertifi(t *testing.T) {
	for _, layout := range []string{"lib/python3.13/site-packages", "Lib/site-packages"} {
		for _, test := range []struct {
			version string
			code    int
		}{
			{"2026.7.22", 1},
			{"2026.10.18rc1", 1},
			{"2026.10.18", 0},
			{"2026.10.18.post1", 0},
		} {
			t.Run(layout+"/"+test.version, func(t *testing.T) {
				root := t.TempDir()
				prefix := venvFixture(t, root, ".venv", false)
				metadata := filepath.Join(prefix, layout, "certifi-"+test.version+".dist-info", "METADATA")
				if err := os.MkdirAll(filepath.Dir(metadata), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(metadata, []byte("Metadata-Version: 2.1\nName: certifi\nVersion: "+test.version+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				output, err := executeLint(t, "--rule", "ENV013", "--format", "json", root)
				if ExitCode(err) != test.code {
					t.Fatalf("virtualenv certifi check: %v\n%s", err, output)
				}
				var report struct {
					Status   string `json:"status"`
					Findings []struct {
						Next     string `json:"next"`
						Evidence struct {
							Paths []string `json:"paths"`
						} `json:"evidence"`
					} `json:"findings"`
				}
				if err := json.Unmarshal([]byte(output), &report); err != nil {
					t.Fatal(err)
				}
				if report.Status != "completed" || len(report.Findings) != test.code {
					t.Fatalf("unexpected virtualenv certificate report: %s", output)
				}
				for _, finding := range report.Findings {
					if len(finding.Evidence.Paths) != 1 || finding.Evidence.Paths[0] != metadata || !strings.Contains(finding.Next, "pip") || !strings.Contains(finding.Next, "certifi>=2026.10.18") || strings.Contains(finding.Next, "conda install") {
						t.Fatalf("virtualenv needs its own metadata path and remediation: %s", output)
					}
				}
			})
		}
	}
}

func TestLintENV013VirtualenvWithoutCertifi(t *testing.T) {
	prefix := venvFixture(t, t.TempDir(), ".venv", true)
	findings, status := lintENV013JSON(t, prefix)
	if len(findings) != 0 || status != "not_applicable" {
		t.Fatalf("virtualenv without local certifi is not applicable: %s %+v", status, findings)
	}
}

func TestLintVirtualenvUnsupportedRulesRemainExplicit(t *testing.T) {
	root := t.TempDir()
	prefix := venvFixture(t, root, ".venv", true)
	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"lint", "--format", "json", prefix})
	err := cmd.Execute()
	if ExitCode(err) != 2 || !strings.Contains(out.String(), "virtualenv lint is not supported") || strings.Contains(out.String(), "no valid conda package metadata") {
		t.Fatalf("unsupported virtualenv rules must be explicit rather than a false pass or conda error: %v\n%s", err, out.String())
	}
	var report struct {
		Status   string            `json:"status"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "incomplete" || len(report.Findings) != 0 {
		t.Fatalf("virtualenv must not receive conda-specific findings: %s", out.String())
	}
}
