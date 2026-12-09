package evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectLockPresenceWithoutSync(t *testing.T) {
	// Use both lockfile shapes exported by conda-lockfiles, independent of the
	// host platform or any Pixi marker in the associated environment.
	const condaLockV1 = `version: 1
metadata:
  channels: [{url: conda-forge}]
  platforms: [linux-64]
package:
- name: demo
  version: '1'
  manager: conda
  platform: linux-64
  url: https://conda.anaconda.org/conda-forge/linux-64/demo-1-0.conda
  hash: {}
`
	const rattlerLockV6 = `version: 6
environments:
  default:
    channels: [{url: conda-forge}]
    packages:
      linux-64:
      - conda: https://conda.anaconda.org/conda-forge/linux-64/demo-1-0.conda
packages:
- conda: https://conda.anaconda.org/conda-forge/linux-64/demo-1-0.conda
  build_number: 0
`
	for _, test := range []struct{ label, name, contents string }{
		{"Pixi v4", "pixi.lock", hostPixiLock},
		{"conda-lockfiles Pixi v6", "pixi.lock", rattlerLockV6},
		{"conda-lockfiles yaml", "conda-lock.yaml", condaLockV1},
		{"conda-lockfiles yml", "conda-lock.yml", condaLockV1},
		{"uv", "uv.lock", "presence only, no supported verifier"},
	} {
		t.Run(test.label, func(t *testing.T) {
			project := t.TempDir()
			lock := filepath.Join(project, test.name)
			hostWrite(t, lock, test.contents)
			p, issue, err := collectProjectContext(context.Background(), project)
			if err != nil || issue != nil || p.LockPath != lock || !strings.Contains(p.Reason, "presence") {
				t.Fatalf("lock presence = %+v %+v %v", p, issue, err)
			}
		})
	}
}

func TestProjectMalformedPixiLockIsUnknown(t *testing.T) {
	project := t.TempDir()
	hostWrite(t, filepath.Join(project, "pixi.lock"), "version: 4\nenvironments: [malformed\n")
	p, issue, err := collectProjectContext(context.Background(), project)
	if err != nil || issue == nil || p.LockPath != "" {
		t.Fatalf("malformed Pixi lock accepted: %+v %+v %v", p, issue, err)
	}
}

func TestProjectRejectsSymlinkLock(t *testing.T) {
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.lock")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(project, "pixi.lock")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, issue, err := collectProjectContext(context.Background(), project)
	if err != nil || issue == nil {
		t.Fatalf("symlink lock accepted: %+v %v", issue, err)
	}
}

func TestFileIdentityEscapesControlCharacters(t *testing.T) {
	id := FileID("/tmp/env\nname")
	if id != "file:///tmp/env%0Aname" {
		t.Fatalf("unsafe identity %q", id)
	}
}
