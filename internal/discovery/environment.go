package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type MarkerKind string

// Environment marker kinds.
const (
	MarkerKindCondaMeta MarkerKind = "conda-meta"
	MarkerKindVenvCfg   MarkerKind = "venv-cfg"
)

// AsEnvKind converts the marker kind to an env kind.
func (k MarkerKind) AsEnvKind() string {
	switch k {
	case MarkerKindVenvCfg:
		return KindVenv
	case MarkerKindCondaMeta:
		return KindConda
	default:
		panic("not reachable")
	}
}

// EnvMarker is a file that implies a Python environment.
//
// Path:            the filename of the marker file
// Kind:            one of the MarkerKind* values
// CondaRevision:   conda history only and is always nil for venvs
// Created:         indicates approximately when the environment was created
// Modified:        when the environment was last changed
type EnvMarker struct {
	Path          string
	Kind          MarkerKind
	CondaRevision *int
	Created       time.Time
	Modified      time.Time
}

func newEnvMarker(path string, kind MarkerKind, stat *os.FileInfo) EnvMarker {
	marker := EnvMarker{
		Path: path,
		Kind: kind,
	}
	if stat != nil {
		marker.Modified = (*stat).ModTime()
		marker.Created, _ = getFileCreatedTS(nil, "", stat)
	}
	return marker
}

// newVenvCfg returns an env marker based on the given filename and info.
func newVenvCfg(path string, stat *os.FileInfo) EnvMarker {
	return newEnvMarker(path, MarkerKindVenvCfg, stat)
}

// newCondaMeta returns an env marker based on the given filename and info.
func newCondaMeta(path string, revision *int, stat *os.FileInfo) EnvMarker {
	marker := newEnvMarker(path, MarkerKindCondaMeta, stat)
	marker.CondaRevision = revision
	return marker
}

// relPath returns the marker's path relative to the env prefix.
func (m EnvMarker) relPath() string {
	switch m.Kind {
	case MarkerKindCondaMeta:
		return filepath.Base(m.Path)
	case MarkerKindVenvCfg:
		return filepath.Base(m.Path)
	default:
		panic("not reachable")
	}
}

// getPrefix returns the corresponding environment prefix directory.
func (m EnvMarker) getPrefix() string {
	// We assume m.Path is normalized.
	switch m.Kind {
	case MarkerKindCondaMeta:
		return filepath.Dir(m.Path)
	case MarkerKindVenvCfg:
		return filepath.Dir(m.Path)
	default:
		panic("not reachable")
	}
}

// getExecutable returns the corresponding Python executable.
// It returns "" if it couldn't be resolved.
func (m EnvMarker) getExecutable(version string) string {
	switch m.Kind {
	case MarkerKindCondaMeta:
		prefix := m.getPrefix()
		return getVenvExe(prefix, version)
	case MarkerKindVenvCfg:
		prefix := m.getPrefix()
		return getVenvExe(prefix, version)
	default:
		panic("not reachable")
	}
}

// asEnv returns the corresponding environment, without filling in
// any info (expect what can be simply inferred).
func (m EnvMarker) asEnv() Environment {
	prefix := m.getPrefix()
	return Environment{
		Name:       filepath.Base(prefix),
		Path:       prefix,
		Kind:       m.Kind.AsEnvKind(),
		Revision:   m.CondaRevision,
		Prefix:     prefix,
		Executable: m.getExecutable(""),
		Created:    m.Created,
		Modified:   m.Modified,
	}
}

// resolveEnv returns the corresponding environment, with all info filled in.
func (m EnvMarker) resolveEnv(scope *os.Root) (env Environment, issues []Issue) {
	version, versionIssues := m.resolveVersion(scope)
	issues = append(issues, versionIssues...)

	// We assume m.Path is normalized.
	env = m.asEnv()
	env.Version = version

	// Update the executable relative to the version.
	env.Executable = m.getExecutable(version)

	// Fill in missing timestamps.
	if scope != nil {
		var stat *os.FileInfo = nil

		created, createdIssues := m.resolveCreated(scope, stat)
		issues = append(issues, createdIssues...)
		env.Created = created

		modified, modifiedIssues := m.resolveModified(scope, stat)
		issues = append(issues, modifiedIssues...)
		env.Modified = modified
	}

	return
}

// resolveVersion returns the environment's Python version.
func (m EnvMarker) resolveVersion(scope *os.Root) (version string, issues []Issue) {
	switch m.Kind {
	case MarkerKindCondaMeta:
		// XXX Get version from the python-....json file in the conda-meta dir.
	case MarkerKindVenvCfg:
		// XXX Get from venv.cfg.
	}

	if version == "" {
		exe := m.getExecutable("")
		cliVersion, err := getVersionFromCLI(exe)
		if err != nil {
			issues = append(issues, issueFromError(exe, err))
		} else {
			version = cliVersion
		}
	}

	return
}

// resolveCreated returns the timestamp, if possible.
func (m EnvMarker) resolveCreated(scope *os.Root, stat *os.FileInfo) (created time.Time, issues []Issue) {
	created = m.Created
	if !created.IsZero() {
		return
	}
	var err error
	name := m.relPath()
	created, err = getFileCreatedTS(scope, name, stat)
	if err != nil {
		issues = append(issues, issueFromError(name, err))
	}
	return
}

// resolveModified returns the timestamp, if possible.
func (m EnvMarker) resolveModified(scope *os.Root, stat *os.FileInfo) (modified time.Time, issues []Issue) {
	modified = m.Modified
	if scope != nil {
		if modified.IsZero() {
			name := m.relPath()
			statVal, err := scope.Lstat(name)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					issues = append(issues, issueFromError(name, err))
				}
				return
			}
			*stat = statVal
			modified = statVal.ModTime()
		}
		if m.Kind == MarkerKindVenvCfg {
			modified = siteModified(scope, modified)
		}
	}
	return
}

// Environment kinds. Kind is set on every discovered environment.
const (
	KindConda = "conda"
	KindVenv  = "venv"
)

// Environment is a Python installation.
//
// Name:        for virtual environments, the directory name, not a registry alias;
// |            the name is omitted for global environments
// Path:        identifies the environment uniquely; for virtual environments
// |            it is the prefix and for global environments it is the executable
// Kind:        KindConda or KindVenv (or one of the global kinds)
// Revision:    conda history only and is always nil for venvs
// Version:     the Python version
// Prefix:      the environment's prefix directory (see sys.prefix)
// Executable:  the environment's Python executable (see sys.executable)
// Created:     indicates approximately when the environment was created
// Modified:    when the environment was last changed, including when installed dist
// |            packages were changed
//
// All but the first two fields may be empty/zero, indicating they are not known
// (for example, the timestamps for image environments). Those are omitted
// from JSON output.
// XXX Rename Revision to CondaRevision?
type Environment struct {
	Name       string    `json:"name"`
	Path       string    `json:"path"`
	Kind       string    `json:"kind"`
	Revision   *int      `json:"revision,omitzero"`
	Version    string    `json:"version,omitempty"`
	Prefix     string    `json:"prefix,omitempty"`
	Executable string    `json:"executable,omitempty"`
	Created    time.Time `json:"created,omitzero"`
	Modified   time.Time `json:"modified,omitzero"`
}

// getVenvExe infers the python executable for the given env prefix.
func getVenvExe(prefix string, version string) string {
	if prefix == "" {
		return ""
	}
	name := getVersionExeName(version)
	if runtime.GOOS == "windows" {
		return filepath.Join(prefix, "Scripts", fmt.Sprintf("%s.exe", name))
	} else {
		return filepath.Join(prefix, "bin", name)
	}
}

// getVersionExeName returns the version-specific name for a python executable.
func getVersionExeName(version string) string {
	if version == "" {
		return "python3"
	}
	match := regexp.MustCompile(`^(?:python)?(\d+)\.(\d+)`).FindStringSubmatch(version)
	major, minor := match[1], match[2]
	return fmt.Sprintf("python%s.%s", major, minor)
}

// venvSitePackages matches a venv's site-packages directories on POSIX and Windows.
var sitePackages = []string{"lib/python*/site-packages", "lib64/python*/site-packages", "Lib/site-packages"}

// siteModified returns the latest modification time of the env's
// site-packages directories. A directory's time changes whenever an entry
// is added or removed, so installing, upgrading or removing a package
// updates it. Unreadable locations are skipped.
func siteModified(scope *os.Root, modified time.Time) time.Time {
	for _, pattern := range sitePackages {
		sites, _ := fs.Glob(scope.FS(), pattern)
		for _, site := range sites {
			if info, err := fs.Stat(scope.FS(), site); err == nil && info.ModTime().After(modified) {
				modified = info.ModTime()
			}
		}
	}
	return modified
}

// getVersionFromCLI runs the given python executable and returns its version.
func getVersionFromCLI(exe string) (string, error) {
	if exe == "" {
		// XXX Fail?
		return "", nil
	}
	// Run "Python -V".
	cmd := exec.Command(exe, "-V")
	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}
	for _, value := range strings.Fields(string(out)) {
		if value[0] >= '0' && value[0] <= '9' {
			return value, nil
		}
	}
	return "", nil
}
