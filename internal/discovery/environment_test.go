package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestNewGlobalExe(t *testing.T) {
	testCases := []struct {
		goos string
		exe  string
		kind MarkerKind
	}{
		{"linux", "/usr/bin/python3.12", MarkerKindSystemExe},
		{"linux", "/usr/local/bin/python3.12", MarkerKindSystemExe},
		{"linux", "/opt/python3.12/bin/python3.12", MarkerKindUserExe},
		{"linux", "/home/myuser/python-builds/py312/bin/python3.12", MarkerKindUserExe},
		{"windows", `C:\Users\erics\AppData\Local\Python\bin\python3.12`, MarkerKindUserExe},
		{"darwin", "/opt/python3.12/bin/python3.12", MarkerKindUserExe},
	}
	for _, tc := range testCases {
		if runtime.GOOS != tc.goos {
			continue
		}
		want := EnvMarker{Path: tc.exe, Kind: tc.kind}
		t.Run(tc.exe, func(t *testing.T) {
			marker := newGlobalExe(tc.exe, nil)
			if !reflect.DeepEqual(marker, want) {
				t.Logf("prefix: %s", getGlobalPrefix(tc.exe))
				t.Fatalf("\ngot:\n%s\nwant:\n%s", toJSON(marker), toJSON(want))
			}
		})
	}
}

func TestFindSitePackages(t *testing.T) {
	stdRel := "lib/python3.12/site-packages"
	if runtime.GOOS == "windows" {
		stdRel = `Lib\site-packages`
	}

	envs := NewEnvsFixture(t)

	createPrefix := func(version string, kind EnvKind) EnvFixture {
		t.Helper()
		env := envs.CreatePrefix("")
		env.Version = version
		env.Kind = kind
		return env
	}

	run := func(fix EnvFixture, label string, expected []FindSitePackagesResult) {
		t.Helper()
		t.Run(fmt.Sprintf("%s (version: %v, kind: %v)", label, fix.Version, fix.Kind), func(t *testing.T) {
			t.Helper()
			results := findSitePackages(fix.Scope, fix.Version, fix.Kind)
			if !reflect.DeepEqual(results, expected) {
				t.Fatalf("got unexpected results:\ngot: %s\nexpected: %s", toJSON(results), toJSON(expected))
			}
		})
	}

	if runtime.GOOS == "windows" {
		for _, version := range []string{"", "3.12.1"} {
			// Technically there are no system installations on Windows.
			for _, kind := range []EnvKind{KindUnknown, KindSystem, KindUser, KindVenv, KindConda} {
				env := createPrefix(version, kind)
				defer func() { _ = env.Close() }()

				run(env, "not found", []FindSitePackagesResult{
					{stdRel, "", nil},
				})

				// Create the standard directory.
				env.MakeSubdir(stdRel)
				run(env, "found", []FindSitePackagesResult{
					{stdRel, stdRel, nil},
				})
			}
		}
		return
	}

	// On non-Windows, try with a version first.
	std64Rel := "lib64/python3.12/site-packages"
	// The system kind gets special treatment below.
	for _, kind := range []EnvKind{KindUnknown, KindUser, KindVenv, KindConda} {
		env := createPrefix("3.12.1", kind)
		defer func() { _ = env.Close() }()

		run(env, "not found", []FindSitePackagesResult{
			{stdRel, "", nil},
			{std64Rel, "", nil},
		})

		// Create the lib64 entry.
		std64 := env.MakeSubdir(std64Rel)
		run(env, "lib64 location found", []FindSitePackagesResult{
			{stdRel, "", nil},
			{std64Rel, std64Rel, nil},
		})

		// Create the standard directory.
		env.MakeSubdir(stdRel)
		run(env, "standard location found (w/ lib64)", []FindSitePackagesResult{
			{stdRel, stdRel, nil},
		})

		// Remove the lib64 entry.
		if err := os.RemoveAll(std64); err != nil {
			t.Fatal(err)
		}
		run(env, "standard location found (w/o lib64)", []FindSitePackagesResult{
			{stdRel, stdRel, nil},
		})
	}

	// Now try without a version.
	for _, kind := range []EnvKind{KindUnknown, KindUser, KindVenv, KindConda} {
		env := createPrefix("", kind)
		defer func() { _ = env.Close() }()

		run(env, "not found", []FindSitePackagesResult{
			{"lib/python*/site-packages", "", nil},
			{"lib64/python*/site-packages", "", nil},
		})

		// Create the lib entry.
		std := env.MakeSubdir(stdRel)
		run(env, "lib location only", []FindSitePackagesResult{
			{"lib/python*/site-packages", stdRel, nil},
			{"lib64/python*/site-packages", "", nil},
		})

		// Create the lib64 entry.
		env.MakeSubdir(std64Rel)
		run(env, "lib and lib64 locations", []FindSitePackagesResult{
			{"lib/python*/site-packages", stdRel, nil},
			{"lib64/python*/site-packages", std64Rel, nil},
		})

		// Remove the lib entry.
		if err := os.RemoveAll(std); err != nil {
			t.Fatal(err)
		}
		run(env, "lib64 location only)", []FindSitePackagesResult{
			{"lib/python*/site-packages", "", nil},
			{"lib64/python*/site-packages", std64Rel, nil},
		})
	}

	// The system kind gets special treatment.
	env := createPrefix("3.12.1", KindSystem)
	defer func() { _ = env.Close() }()

	run(env, "not found", []FindSitePackagesResult{
		{stdRel, "", nil},
		{std64Rel, "", nil},
	})

	// Create the standard directory.
	env.MakeSubdir(stdRel)
	if runtime.GOOS == "linux" {
		run(env, "found", []FindSitePackagesResult{
			{stdRel, stdRel, nil},
			{"local/lib/python3.12/dist-packages", "", nil},
			{"local/lib64/python3.12/dist-packages", "", nil},
		})
	} else {
		run(env, "found", []FindSitePackagesResult{
			{stdRel, stdRel, nil},
		})
	}
}

//---------------------------
// fixtures

var numEnvs int

func nextName(prefix string) string {
	if prefix == "" {
		prefix = "env"
	}
	numEnvs += 1
	return fmt.Sprintf("%s-%d", prefix, numEnvs)
}

type EnvsFixture struct {
	T       *testing.T
	Root    string
	Created struct {
		Names    map[string]bool
		Prefixes []string
	}
}

func NewEnvsFixture(t *testing.T) EnvsFixture {
	fix := EnvsFixture{
		T:    t,
		Root: t.TempDir(),
	}
	fix.Created.Names = make(map[string]bool)
	fix.Created.Prefixes = []string{}
	return fix
}

func (fix *EnvsFixture) CreatePrefix(name string) EnvFixture {
	globalName := nextName("")
	if name == "" {
		name = globalName
	}
	if fix.Created.Names[name] {
		fix.T.Fatalf("already created: %s", name)
	}
	env := _createEnvPrefix(fix.T, fix.Root, name)
	fix.Created.Names[name] = true
	fix.Created.Prefixes = append(fix.Created.Prefixes, env.Prefix)
	return env
}

type EnvFixture struct {
	T       *testing.T
	Prefix  string
	Scope   *os.Root
	Version string
	Kind    EnvKind
	Created bool
	Closed  bool
}

func CreateEnvPrefix(t *testing.T, root string, name string) EnvFixture {
	if root == "" {
		root = t.TempDir()
	}
	globalName := nextName("")
	if name == "" {
		name = globalName
	}
	return _createEnvPrefix(t, root, name)
}

func _createEnvPrefix(t *testing.T, root string, name string) EnvFixture {
	prefix := filepath.Join(root, name)
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	scope, err := os.OpenRoot(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return EnvFixture{
		T:       t,
		Prefix:  prefix,
		Scope:   scope,
		Created: true,
	}
}

func (fix *EnvFixture) Close() error {
	if fix.Closed {
		return nil
	}
	fix.Closed = true
	if fix.Scope != nil {
		if err := fix.Scope.Close(); err != nil {
			fix.T.Log(err)
		}
		fix.Scope = nil
	}
	if fix.Created {
		err := os.RemoveAll(fix.Prefix)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			fix.T.Fatal(err)
		}
	}
	return nil
}

func (fix EnvFixture) SubFile(relfile string) string {
	return filepath.Join(fix.Prefix, relfile)
}

func (fix EnvFixture) MakeSubdir(reldir string) string {
	dirname := fix.SubFile(reldir)
	if err := os.MkdirAll(dirname, 0o755); err != nil {
		fix.T.Fatal(err)
	}
	return dirname
}
