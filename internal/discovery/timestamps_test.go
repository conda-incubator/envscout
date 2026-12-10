package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func findOnly(t *testing.T, root string) Environment {
	t.Helper()
	report, err := Find(context.Background(), []string{root}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Environments) != 1 || len(report.Issues) != 0 {
		t.Fatalf("report = %+v, want one environment and no issues", report)
	}
	return report.Environments[0]
}

func TestEnvironmentJSONOmitsUnknownTimestamps(t *testing.T) {
	unknown, err := json.Marshal(Environment{Name: "e"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(unknown), "created") || strings.Contains(string(unknown), "modified") {
		t.Fatalf("zero timestamps serialized: %s", unknown)
	}
	known, err := json.Marshal(Environment{Name: "e", Modified: time.Date(2021, 6, 7, 8, 9, 10, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(known), `"modified":"2021-06-07T08:09:10Z"`) {
		t.Fatalf("known timestamp missing: %s", known)
	}
}

// Installing a package must not move Created. On Linux, Stat_t.Ctim would.
func TestFindCreatedSurvivesInstall(t *testing.T) {
	start := time.Now()
	root := t.TempDir()
	prefix := filepath.Join(root, "env")
	makePrefix(t, prefix)
	created := findOnly(t, root).Created
	if created.IsZero() {
		if runtime.GOOS == "linux" {
			t.Skip("filesystem records no birth time")
		}
		t.Fatal("created is zero")
	}
	// The window is generous because filesystem clocks can be coarser than time.Now.
	if created.Before(start.Add(-time.Second)) || created.After(time.Now().Add(time.Second)) {
		t.Fatalf("created = %v, want a time during this test", created)
	}
	time.Sleep(100 * time.Millisecond)
	writeFile(t, filepath.Join(prefix, "conda-meta", "numpy-2.0-0.json"), "{}")
	if after := findOnly(t, root).Created; !after.Equal(created) {
		t.Fatalf("created moved from %v to %v after install", created, after)
	}
}

// pyvenv.cfg never changes after creation, so Modified must follow site-packages.
func TestFindVenvModifiedFollowsSitePackages(t *testing.T) {
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	installed := time.Date(2021, 6, 7, 8, 9, 10, 0, time.UTC)
	site := "lib/python3.12/site-packages"
	if runtime.GOOS == "windows" {
		site = `Lib\site-packages`
	}
	root := t.TempDir()
	venv := filepath.Join(root, "v")
	writeVenvCfg(t, venv, "home = /x\n")
	sitePath := filepath.Join(venv, site)
	writeFile(t, filepath.Join(sitePath, "demo-1.dist-info", "METADATA"), "Name: demo\nVersion: 1\n")
	for path, mtime := range map[string]time.Time{filepath.Join(venv, pyvenvMarker): old, sitePath: installed} {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	env := findOnly(t, root)
	if env.SitePackages != sitePath {
		t.Fatalf("mismatched site-packages directories\ngenerated: %s\nfrom env:  %s\nenv: %s", sitePath, env.SitePackages, toJSON(env))
	}
	if got := env.Modified; !got.Equal(installed) {
		t.Fatalf("site-packages modified timestamp mismatch\nwant: %v\ngot:  %v\nenv: %s", installed.UTC(), got.UTC(), toJSON(env))
	}
}
