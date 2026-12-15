package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const findDetectorWorkspaceFields = `name = "lock-fixture"
channels = ["conda-forge"]
platforms = ["linux-64"]
`

const findDetectorWorkspace = "[workspace]\n" + findDetectorWorkspaceFields
const findDetectorLockContents = "not a lockfile document\n"

func TestFindLockDetectorPixi(t *testing.T) {
	t.Run("detached marker without resolved platform", func(t *testing.T) {
		root := findDetectorRoot(t)
		prefix := filepath.Join(root, "prefixes", "demo")
		project := filepath.Join(root, "project")
		writeFindDetectorFile(t, prefix, "conda-meta/pkg.json", "{}")
		manifest := writeFindDetectorFile(t, project, "pixi.toml", findDetectorWorkspace)
		lock := writeFindDetectorFile(t, project, "pixi.lock", findDetectorLockContents)
		marker, err := json.Marshal(map[string]string{"manifest_path": manifest, "environment_name": "default"})
		if err != nil {
			t.Fatal(err)
		}
		writeFindDetectorFile(t, prefix, "conda-meta/pixi", string(marker))

		assertFindLockDetector(t, []string{prefix, project}, prefix, "true", findDetectorLock{Path: lock, Basis: "declared"})
		assertFindLockDetector(t, []string{prefix}, prefix, "null", findDetectorLock{})
	})

	t.Run("malformed marker blocks workspace fallback", func(t *testing.T) {
		root := findDetectorRoot(t)
		prefix := filepath.Join(root, ".conda", "envs", "default")
		writeFindDetectorFile(t, prefix, "conda-meta/pkg.json", "{}")
		writeFindDetectorFile(t, prefix, "conda-meta/pixi", `{"manifest_path":`)
		writeFindDetectorFile(t, root, "conda.toml", findDetectorWorkspace)
		writeFindDetectorFile(t, root, "conda.lock", findDetectorLockContents)

		assertFindLockDetector(t, []string{root}, prefix, "null", findDetectorLock{})
	})
}

func TestFindLockDetectorCondaWorkspace(t *testing.T) {
	const nativeEnvironments = `[environments]
qa = ["checks"]
[feature.checks.dependencies]
pytest = "*"
`
	const nativeNamed = findDetectorWorkspace + "envs-dir = \".conda/envs\"\n" + nativeEnvironments
	const embedded = `[project]
name = "embedded-lock-fixture"
version = "0.1.0"
[tool.conda.workspace]
` + findDetectorWorkspaceFields + `[tool.conda.environments]
qa = ["checks"]
[tool.conda.feature.checks.dependencies]
pytest = "*"
`
	for _, tc := range []struct {
		name, env string
		manifests map[string]string
		want      string
	}{
		{
			name: "implicit default", env: "default",
			manifests: map[string]string{"conda.toml": findDetectorWorkspace}, want: "true",
		},
		{
			name: "implicit default with empty environments", env: "default",
			manifests: map[string]string{"conda.toml": findDetectorWorkspace + "[environments]\n"}, want: "true",
		},
		{
			name: "named native environment", env: "qa",
			manifests: map[string]string{"conda.toml": nativeNamed}, want: "true",
		},
		{
			name: "named embedded environment", env: "qa",
			manifests: map[string]string{"pyproject.toml": embedded}, want: "true",
		},
		{
			name: "tasks only native manifest allows embedded workspace", env: "qa",
			manifests: map[string]string{"conda.toml": "[tasks]\ncheck = 'pytest'\n", "pyproject.toml": embedded}, want: "true",
		},
		{
			name: "empty native manifest allows embedded workspace", env: "qa",
			manifests: map[string]string{"conda.toml": "", "pyproject.toml": embedded}, want: "true",
		},
		{
			name: "malformed native manifest blocks embedded fallback", env: "qa",
			manifests: map[string]string{"conda.toml": "[workspace", "pyproject.toml": embedded}, want: "null",
		},
		{
			name: "native manifest takes precedence over pixi", env: "qa",
			manifests: map[string]string{"conda.toml": nativeNamed, "pixi.toml": findDetectorWorkspace}, want: "true",
		},
		{
			name: "pixi manifest blocks embedded fallback", env: "qa",
			manifests: map[string]string{"pixi.toml": findDetectorWorkspace, "pyproject.toml": embedded}, want: "null",
		},
		{
			name: "mismatched envs-dir blocks embedded fallback", env: "qa",
			manifests: map[string]string{
				"conda.toml":     findDetectorWorkspace + "envs-dir = \"custom\"\n" + nativeEnvironments,
				"pyproject.toml": embedded,
			},
			want: "null",
		},
		{
			name: "undeclared environment", env: "other",
			manifests: map[string]string{"conda.toml": nativeNamed}, want: "null",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := findDetectorRoot(t)
			prefix := filepath.Join(root, ".conda", "envs", tc.env)
			writeFindDetectorFile(t, prefix, "conda-meta/pkg.json", "{}")
			for name, contents := range tc.manifests {
				writeFindDetectorFile(t, root, name, contents)
			}
			lock := writeFindDetectorFile(t, root, "conda.lock", findDetectorLockContents)
			var want findDetectorLock
			if tc.want == "true" {
				want = findDetectorLock{Path: lock, Basis: "layout"}
			}
			assertFindLockDetector(t, []string{root}, prefix, tc.want, want)
		})
	}
}

func TestFindLockDetectorPipenv(t *testing.T) {
	const pipfile = "[packages]\npytest = \"*\"\n"
	t.Run("detached backlink requires Pipfile", func(t *testing.T) {
		root := findDetectorRoot(t)
		project := filepath.Join(root, "project")
		prefix := venvFixture(t, root, "detached-venv", false)
		writeFindDetectorFile(t, prefix, ".project", project+"\n")
		lock := writeFindDetectorFile(t, project, "Pipfile.lock", findDetectorLockContents)
		assertFindLockDetector(t, []string{root}, prefix, "null", findDetectorLock{})

		writeFindDetectorFile(t, project, "Pipfile", pipfile)
		assertFindLockDetector(t, []string{root}, prefix, "true", findDetectorLock{Path: lock, Basis: "declared"})
	})

	t.Run("same lock through layout and backlink prefers declared", func(t *testing.T) {
		root := findDetectorRoot(t)
		prefix := venvFixture(t, root, ".venv", false)
		writeFindDetectorFile(t, root, "Pipfile", pipfile)
		lock := writeFindDetectorFile(t, root, "Pipfile.lock", findDetectorLockContents)
		writeFindDetectorFile(t, prefix, ".project", root+"\r\n")
		assertFindLockDetector(t, []string{root}, prefix, "true", findDetectorLock{Path: lock, Basis: "declared"})
	})

	t.Run("local and declared projects conflict", func(t *testing.T) {
		root := findDetectorRoot(t)
		local := filepath.Join(root, "local")
		declared := filepath.Join(root, "declared")
		prefix := venvFixture(t, local, ".venv", false)
		writeFindDetectorFile(t, prefix, ".project", declared+"\n")
		writeFindDetectorFile(t, local, "Pipfile", pipfile)
		writeFindDetectorFile(t, declared, "Pipfile", pipfile)
		localLock := writeFindDetectorFile(t, local, "Pipfile.lock", findDetectorLockContents)
		declaredLock := writeFindDetectorFile(t, declared, "Pipfile.lock", findDetectorLockContents)
		assertFindLockDetector(t, []string{root}, prefix, "null", findDetectorLock{},
			findDetectorLock{Path: declaredLock, Basis: "declared"},
			findDetectorLock{Path: localLock, Basis: "layout"},
		)
	})
}

type findDetectorLock struct {
	Path  string `json:"path"`
	Basis string `json:"basis"`
}

func assertFindLockDetector(t *testing.T, roots []string, prefix, state string, lock findDetectorLock, candidates ...findDetectorLock) {
	t.Helper()
	stdout, stderr, err := runCLI(t, context.Background(), append([]string{"find", "--format=json", "--lockfiles"}, roots...)...)
	if err != nil {
		t.Fatalf("find %v: %v\n%s", roots, err, stderr)
	}
	var report struct {
		Environments []struct {
			Path       string             `json:"path"`
			Associated json.RawMessage    `json:"has_associated_lockfile"`
			LockPath   string             `json:"lockfile_path"`
			LockBasis  string             `json:"lockfile_basis"`
			Candidates []findDetectorLock `json:"lockfile_candidates"`
		} `json:"environments"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode find report: %v\n%s", err, stdout)
	}
	if len(report.Environments) != 1 || report.Environments[0].Path != prefix {
		t.Fatalf("want exactly one environment at %s:\n%s", prefix, stdout)
	}
	env := report.Environments[0]
	if string(env.Associated) != state || env.LockPath != lock.Path || env.LockBasis != lock.Basis || !slices.Equal(env.Candidates, candidates) {
		t.Fatalf("want association %s, lock %+v, candidates %+v:\n%s", state, lock, candidates, stdout)
	}
}

func findDetectorRoot(t testing.TB) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func writeFindDetectorFile(t testing.TB, root, relative, contents string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
