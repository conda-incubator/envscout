package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conda-incubator/envscout/internal/discovery"
	"github.com/conda-incubator/envscout/internal/inventory"
)

func TestFindLockfilesJSON(t *testing.T) {
	contract := jsonContract(t, loadJSONContracts(t), "find")
	root := findDetectorRoot(t)
	venvFixture(t, root, ".venv", false)
	paths := map[string]string{"uv": filepath.Join(root, "uv.lock"), "poetry": filepath.Join(root, "poetry.lock")}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name, want string, extra map[string]string, roots ...string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			out, stderr, err := runCLI(t, context.Background(), append([]string{"find", "--format=json", "--lockfiles"}, roots...)...)
			var report struct {
				Environments []map[string]json.RawMessage `json:"environments"`
				Issues       []json.RawMessage            `json:"issues"`
			}
			if decodeErr := json.Unmarshal([]byte(out), &report); err != nil || decodeErr != nil || (len(roots) != 0 && (len(report.Environments) != 1 || len(report.Issues) != 0 || stderr != "")) {
				t.Fatalf("find: %v (%v)\nstdout=%s\nstderr=%s", err, decodeErr, out, stderr)
			}
			assertJSONContract(t, contract, out)
			var row map[string]json.RawMessage
			for _, env := range report.Environments {
				var path string
				if json.Unmarshal(env["path"], &path) == nil && path == filepath.Join(root, ".venv") {
					row = env
					break
				}
			}
			if row == nil {
				t.Fatalf("fixture not found: %s", out)
			}
			if got := string(row["has_associated_lockfile"]); got != want {
				t.Fatalf("association = %q, want %s: %s", got, want, out)
			}
			for _, key := range []string{"lockfile_path", "lockfile_basis", "lockfile_candidates"} {
				var compact bytes.Buffer
				if data, ok := row[key]; ok {
					if err := json.Compact(&compact, data); err != nil {
						t.Fatal(err)
					}
				}
				if got := compact.String(); got != extra[key] {
					t.Errorf("%s = %q, want %q", key, got, extra[key])
				}
			}
			if string(row["revision"]) != "null" || string(row["kind"]) != `"venv"` {
				t.Fatalf("existing JSON changed: %s", out)
			}
		})
	}
	quoted := func(s string) string { data, _ := json.Marshal(s); return string(data) }
	check("no project", "null", nil, root)
	write("pyproject.toml", "[project]\nname = 'demo'\n")
	check("checked missing", "false", nil, root)
	write("uv.lock", "this test does not require a parseable lockfile")
	want := map[string]string{"lockfile_path": quoted(paths["uv"]), "lockfile_basis": `"layout"`}
	check("uv layout", "true", want, root)
	if out, _, err := runCLI(t, context.Background(), "find", "--format=json", root); err != nil || strings.Contains(out, `"has_associated_lockfile"`) {
		t.Fatalf("default JSON changed: %v\n%s", err, out)
	}
	check("prefix outside project scope", "null", nil, filepath.Join(root, ".venv"))
	useFindFixtureHome(t, root)
	check("known location", "true", want)
	write("poetry.lock", "not parsed")
	check("ambiguous", "null", map[string]string{"lockfile_candidates": `[{"path":` + quoted(paths["poetry"]) + `,"basis":"layout"},{"path":` + quoted(paths["uv"]) + `,"basis":"layout"}]`}, root)
	write("poetry.lock", "")
	check("empty competing lock", "null", nil, root)
	if out, _, err := runCLI(t, context.Background(), "find", "--format=text", root); err != nil || strings.Contains(out, "uv.lock") || !strings.Contains(out, ".venv") {
		t.Fatalf("text output changed: %v\n%s", err, out)
	}
}

func useFindFixtureHome(t testing.TB, root string) {
	t.Helper()
	t.Chdir(root)
	for _, key := range []string{"CONDA_PREFIX", "CONDA_ROOT", "CONDA_ENVS_PATH", "MAMBA_ROOT_PREFIX", "PIXI_HOME", "PIXI_PROJECT_ROOT", "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "WORKON_HOME", "POETRY_VIRTUALENVS_PATH", "POETRY_CACHE_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "LOCALAPPDATA", "PROGRAMDATA"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
}

func TestFindLockfileFlagRequiresLocalJSON(t *testing.T) {
	for _, args := range [][]string{
		{"find", "--lockfiles"},
		{"find", "--format=json", "--source=oci-archive", "--platform=linux/amd64", "--lockfiles", "image.tar"},
	} {
		if out, _, err := runCLI(t, context.Background(), args...); out != "" || ExitCode(err) != 2 || !strings.Contains(err.Error(), "--lockfiles requires local find --format=json") {
			t.Fatalf("find %v: %v\nstdout=%s", args, err, out)
		}
	}
}

func TestFindLockfileAssociationsRespectScope(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	venvFixture(t, project, ".venv", false)
	for file, value := range map[string]string{"pyproject.toml": "[project]\nname='demo'\n", "uv.lock": "lock"} {
		if err := os.WriteFile(filepath.Join(project, file), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"find", "--format=json", "--lockfiles", root, filepath.Join(project, ".venv"), "--exclude", "project"}
	out, _, err := runCLI(t, context.Background(), args...)
	var report map[string]json.RawMessage
	if decodeErr := json.Unmarshal([]byte(out), &report); err != nil || decodeErr != nil || string(report["environments"]) != "[]" {
		t.Fatalf("locked project bypassed discovery exclusions: %v (%v)\n%s", err, decodeErr, out)
	}
	assertJSONContract(t, jsonContract(t, loadJSONContracts(t), "find"), out)
}

func TestFindLockfilePathsDoNotFollowLinks(t *testing.T) {
	root, outside := findDetectorRoot(t), findDetectorRoot(t)
	project := filepath.Join(root, "project")
	prefix := venvFixture(t, project, ".venv", false)
	writeFindDetectorFile(t, project, "pyproject.toml", "[project]\nname='demo'\n")
	writeFindDetectorFile(t, outside, "Pipfile", "[packages]\n")
	writeFindDetectorFile(t, outside, "Pipfile.lock", "lock")
	link := filepath.Join(root, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("no symlinks on this filesystem: %v", err)
	}
	writeFindDetectorFile(t, prefix, ".project", link+"\n")
	assertFindLockDetector(t, []string{root}, prefix, "null", findDetectorLock{})
	if err := os.Remove(filepath.Join(prefix, ".project")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "Pipfile.lock"), filepath.Join(project, "uv.lock")); err != nil {
		t.Fatal(err)
	}
	assertFindLockDetector(t, []string{root}, prefix, "null", findDetectorLock{})
}

func TestFindLockfileProbeCountIgnoresUnrelatedFiles(t *testing.T) {
	root := findDetectorRoot(t)
	venvFixture(t, root, ".venv", false)
	writeFindDetectorFile(t, root, "pyproject.toml", "[project]\nname='demo'\n")
	lock := writeFindDetectorFile(t, root, "uv.lock", "contents not inspected")
	find := func() int {
		t.Helper()
		ctx, scope := discovery.WithReportScope(context.Background())
		report, err := discovery.Find(ctx, []string{root}, true)
		if err != nil || len(report.Environments) != 1 {
			t.Fatalf("fixture discovery: %+v %v", report, err)
		}
		results, read := inventory.LocalLockfiles(ctx, scope, report.Environments)
		if len(results) != 1 || results[0].Path != lock {
			t.Fatalf("wrong association: %+v", results)
		}
		if read != 0 {
			t.Fatalf("uv layout should not read any file contents: read %d bytes", read)
		}
		return scope.ProbesUsed()
	}
	before := find()
	for i := range 128 {
		writeFindDetectorFile(t, root, filepath.Join("unrelated", string(rune('a'+i/26))+string(rune('a'+i%26)), "anything.lock"), "ignored")
	}
	if after := find(); before <= 0 || after != before {
		t.Fatalf("probe count changed from %d to %d", before, after)
	}
}
