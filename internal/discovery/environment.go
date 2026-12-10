package discovery

import (
	"bufio"
	"encoding/json"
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

// MarkerKind identifies the kind of environment marker.
type MarkerKind string

// Environment marker kinds.
// Other possibilities (global): homebrew, pyorg, win-store, pyenv
const (
	MarkerKindUnknown   MarkerKind = ""
	MarkerKindSystemExe MarkerKind = "system-exe"
	MarkerKindUserExe   MarkerKind = "user-exe"
	MarkerKindCondaMeta MarkerKind = "conda-meta"
	MarkerKindVenvCfg   MarkerKind = "venv-cfg"
)

// IsGlobal indicates whether or not the environment kind
// is one of the global kinds.
func (k MarkerKind) IsGlobal() bool {
	switch k {
	case MarkerKindUnknown:
		return false
	case MarkerKindSystemExe:
		return true
	case MarkerKindUserExe:
		return true
	case MarkerKindCondaMeta:
		return false
	case MarkerKindVenvCfg:
		return false
	default:
		panic("not reachable")
	}
}

// AsEnvKind converts the marker kind to an env kind.
func (k MarkerKind) AsEnvKind() EnvKind {
	switch k {
	case MarkerKindUnknown:
		return KindUnknown
	case MarkerKindSystemExe:
		return KindSystem
	case MarkerKindUserExe:
		return KindUser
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
	Path          string     `json:"path"`
	Kind          MarkerKind `json:"kind"`
	CondaRevision *int       `json:"condaRevision,omitzero"`
	Created       time.Time  `json:"created,omitzero"`
	Modified      time.Time  `json:"modified,omitzero"`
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

// newGlobalExe returns an env marker based on the given filename and info.
func newGlobalExe(path string, stat *os.FileInfo) EnvMarker {
	if isSystemInstallation(path) {
		return newSystemExe(path, stat)
	} else {
		return newUserExe(path, stat)
	}
}

// newSystemExe returns an env marker based on the given filename and info.
func newSystemExe(path string, stat *os.FileInfo) EnvMarker {
	return newEnvMarker(path, MarkerKindSystemExe, stat)
}

// newUserExe returns an env marker based on the given filename and info.
func newUserExe(path string, stat *os.FileInfo) EnvMarker {
	return newEnvMarker(path, MarkerKindUserExe, stat)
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
	case MarkerKindUnknown:
		return ""
	case MarkerKindSystemExe:
		relPath, _ := filepath.Rel(m.getPrefix(), m.Path)
		return relPath
	case MarkerKindUserExe:
		relPath, _ := filepath.Rel(m.getPrefix(), m.Path)
		return relPath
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
	case MarkerKindUnknown:
		return ""
	case MarkerKindSystemExe:
		return getGlobalPrefix(m.Path)
	case MarkerKindUserExe:
		return getGlobalPrefix(m.Path)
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
	case MarkerKindUnknown:
		return ""
	case MarkerKindSystemExe:
		return m.Path
	case MarkerKindUserExe:
		return m.Path
	case MarkerKindCondaMeta:
		prefix := m.getPrefix()
		name := getVersionExeName(version, "", "")
		return getVirtualExe(prefix, name)
	case MarkerKindVenvCfg:
		prefix := m.getPrefix()
		name := getVersionExeName(version, "", "")
		return getVirtualExe(prefix, name)
	default:
		panic("not reachable")
	}
}

// asEnv returns the corresponding environment, without filling in
// any info (expect what can be simply inferred).
func (m EnvMarker) asEnv() Environment {
	prefix := m.getPrefix()
	exe := m.getExecutable("")
	var name, path string
	if m.Kind.IsGlobal() {
		path = exe
		name = ""
	} else {
		path = prefix
		name = filepath.Base(prefix)
	}
	return Environment{
		Path:       path,
		Kind:       m.Kind.AsEnvKind(),
		Name:       name,
		Revision:   m.CondaRevision,
		Prefix:     prefix,
		Executable: exe,
		Created:    m.Created,
		Modified:   m.Modified,
	}
}

// resolveEnv returns the corresponding environment, with all info filled in.
func (m EnvMarker) resolveEnv(scope *os.Root, execPython bool) (env Environment, issues []Issue) {
	// We assume m.Path is normalized.
	env = m.asEnv()

	if scope == nil {
		opened, err := os.OpenRoot(env.Prefix)
		if err == nil {
			defer func() { _ = opened.Close() }()
			scope = opened
		}
	}

	// Set the base.
	baseExe, version, baseIssues := m.resolveBase(scope, execPython)
	issues = append(issues, baseIssues...)
	env.Base = baseExe

	// Set the version.
	if version == "" {
		resolvedVersion, versionIssues := m.resolveVersion(scope, true, execPython)
		issues = append(issues, versionIssues...)
		version = resolvedVersion
	}
	env.Version = version

	// Update the executable relative to the version.
	env.Executable = m.getExecutable(version)

	// Set the site-packages.
	var site string
	for _, res := range findSitePackages(scope, version, env.Kind) {
		if res.Path != "" {
			site = res.Path
			env.SitePackages = filepath.Join(env.Prefix, site)
			break
		}
	}
	// XXX Don't set a default?
	if site == "" {
		env.SitePackages = getSitePackages(env.Prefix, version, "")
	}

	// Fill in missing timestamps.
	created, modified, tsIssues := m.resolveTimestamps(scope, nil)
	issues = append(issues, tsIssues...)
	env.Created = created
	env.Modified = modified

	return
}

// resolveBase figured out the base env python executable and version, where possible.
func (m EnvMarker) resolveBase(scope *os.Root, execPython bool) (baseExe string, version string, issues []Issue) {
	envExe := ""
	switch m.Kind {
	case MarkerKindUnknown:
		return
	case MarkerKindSystemExe:
		baseExe = m.Path
	case MarkerKindUserExe:
		baseExe = m.Path
	case MarkerKindCondaMeta:
		// sys.base_prefix is the same as sys.prefix, which incorrectly
		// implies a global environment, so it isn't clear what baseExe
		// should be.
		// XXX Figure it out.
		baseExe = ""
	case MarkerKindVenvCfg:
		filename := m.Path
		var err error
		baseExe, version, err = readVenvCfg(scope, filename)
		if err != nil {
			issues = append(issues, issueFromError(filename, err))
		}
		if baseExe == "" {
			// We'll call identifyBase() later.
			envExe = m.getExecutable(version)
		}
	default:
		panic("not reachable")
	}

	if baseExe == "" && envExe != "" {
		identified, baseVersion, err := identifyBase(envExe, execPython)
		if err != nil {
			issues = append(issues, issueFromError(envExe, err))
		} else {
			baseExe = identified
			if baseVersion != "" {
				if version == "" {
					version = baseVersion
				}
				// XXX Otherwise make sure baseVersion == version (emit issue)?
			}
		}
	}

	return baseExe, version, issues
}

// resolveVersion returns the environment's Python version.
func (m EnvMarker) resolveVersion(scope *os.Root, baseResolved bool, execPython bool) (version string, issues []Issue) {
	switch m.Kind {
	case MarkerKindCondaMeta:
		if scope != nil {
			// fs.Glob() requires / for the separator, regardless of OS.
			found, _ := fs.Glob(scope.FS(), "conda-meta/python-*.json")
			for _, relfile := range found {
				relfile = filepath.FromSlash(relfile)
				if data, err := scope.ReadFile(relfile); err == nil {
					var fields struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					}
					if err := json.Unmarshal(data, &fields); err == nil {
						if fields.Name == "python" {
							version = fields.Version
							break
						}
					}
				}
			}
		}
	case MarkerKindVenvCfg:
		if scope != nil && !baseResolved {
			_, cfgVersion, err := readVenvCfg(scope, pyvenvMarker)
			if err != nil {
				issues = append(issues, issueFromError(m.Path, err))
			} else {
				version = cfgVersion
			}
		}
	}

	if version == "" {
		exe := m.getExecutable("")
		if execPython {
			cliVersion, err := getVersionFromCLI(exe)
			if err != nil {
				issues = append(issues, issueFromError(exe, err))
			} else {
				version = cliVersion
			}
		}
		if version == "" {
			name := extractVersionExeName(exe)
			version, _ = getVersionFromCommonFiles(scope, name, m.Kind.AsEnvKind())
		}
	}

	return
}

// resolveTimestamps returns the created and modified timestamps, if possible.
func (m EnvMarker) resolveTimestamps(scope *os.Root, stat *os.FileInfo) (created time.Time, modified time.Time, issues []Issue) {
	created, createdIssues := m.resolveCreated(scope, stat)
	issues = append(issues, createdIssues...)

	modified, modifiedIssues := m.resolveModified(scope, stat)
	issues = append(issues, modifiedIssues...)

	return created, modified, issues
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
			modified = siteModified(scope, modified, m.Kind.AsEnvKind())
		}
	}
	return
}

// EnvKind identifies the kind of environment.
type EnvKind string

// Environment kinds. Kind is set on every discovered environment.
const (
	KindUnknown EnvKind = ""
	KindSystem  EnvKind = "system-installed"
	KindUser    EnvKind = "user-installed"
	KindConda   EnvKind = "conda"
	KindVenv    EnvKind = "venv"
)

// IsGlobal indicates whether or not the environment kind
// is one of the global kinds.
func (k EnvKind) IsGlobal() bool {
	switch k {
	case KindUnknown:
		return false
	case KindSystem:
		return true
	case KindUser:
		return true
	case KindConda:
		return false
	case KindVenv:
		return false
	default:
		panic("not reachable")
	}
}

// Environment is a Python installation.
//
// Path:        identifies the environment uniquely; for virtual environments
// |            it is the prefix and for global environments it is the executable
// Kind:        KindConda or KindVenv (or one of the global kinds)
// Name:        for virtual environments, the directory name, not a registry alias;
// |            the name is omitted for global environments
// Revision:    conda history only and is always nil for venvs
// Version:     the Python version
// Prefix:      the environment's prefix directory (see sys.prefix)
// Executable:  the environment's Python executable (see sys.executable)
// Base:        the python executable of the base environment (see sys.base_prefix)
// Created:     indicates approximately when the environment was created
// Modified:    when the environment was last changed, including when installed dist
// |            packages were changed
//
// All but the first two fields may be empty/zero, indicating they are not known
// (for example, the timestamps for image environments). Those are omitted
// from JSON output.
// XXX Rename Revision to CondaRevision?
type Environment struct {
	Path         string    `json:"path"`
	Kind         EnvKind   `json:"kind"`
	Name         string    `json:"name,omitempty"`
	Revision     *int      `json:"revision,omitzero"`
	Version      string    `json:"version,omitempty"`
	Prefix       string    `json:"prefix,omitempty"`
	Executable   string    `json:"executable,omitempty"`
	SitePackages string    `json:"sitePackages,omitempty"`
	Base         string    `json:"base,omitempty"`
	Created      time.Time `json:"created,omitzero"`
	Modified     time.Time `json:"modified,omitzero"`
}

// getGlobalPrefix infers the env prefix for the given python executable.
func getGlobalPrefix(exe string) string {
	if exe == "" {
		return ""
	}
	bindir := filepath.Dir(exe)
	if runtime.GOOS == "windows" {
		return bindir
	} else {
		if filepath.Base(bindir) != "bin" {
			return ""
		}
		return filepath.Dir(bindir)
	}
}

// getGlobalExe infers the python executable for the given env prefix.
func getGlobalExe(prefix string, name string) string {
	if prefix == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(prefix, fmt.Sprintf("%s.exe", name))
	} else {
		return filepath.Join(prefix, "bin", name)
	}
}

// getVirtualExe infers the python executable for the given env prefix.
func getVirtualExe(prefix string, name string) string {
	if prefix == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(prefix, "Scripts", fmt.Sprintf("%s.exe", name))
	} else {
		return filepath.Join(prefix, "bin", name)
	}
}

// getSitePackages infers the environment's site-packages directory.
func getSitePackages(prefix string, version string, libname string) string {
	// This is based on the stdlib sysconfig module
	// (purelib/platlib for posix_prefix, nt, posix_venv, and nt_venv).
	var relFile string
	if runtime.GOOS == "windows" {
		relFile = filepath.Join("Lib", "site-packages")
	} else if version == "" {
		return ""
	} else {
		if libname == "" {
			libname = "lib"
		}
		name := getVersionExeName(version, "", "")
		relFile = filepath.Join(libname, name, "site-packages")
	}
	if prefix == "" {
		return relFile
	}
	return filepath.Join(prefix, relFile)
}

// getVersionExeName returns the version-specific name for a python executable.
func getVersionExeName(version string, implLower string, abi string) string {
	if implLower == "" || implLower == "cpython" {
		implLower = "python"
	}
	versionShort := "3"
	if version != "" {
		match := regexp.MustCompile(`^(\d+)\.(\d+)`).FindStringSubmatch(version)
		major, minor := match[1], match[2]
		versionShort = fmt.Sprintf("%s.%s", major, minor)
	}
	return fmt.Sprintf("%s%s%s", implLower, versionShort, abi)
}

// extractVersionExeName returns the version-specific name from a python executable.
func extractVersionExeName(filename string) string {
	re := regexp.MustCompile(`^[a-z]+\d+\.\d+`)
	dir, name := filepath.Split(filename)
	name = strings.TrimSuffix(name, ".exe")
	for name != "" && !re.MatchString(name) {
		dir, name = filepath.Split(dir)
	}
	return name
}

// FindSitePackagesResult contains a result from calling findSitePackages.
type FindSitePackagesResult struct {
	Req  string
	Path string
	Err  error
}

// findSitePackages returns the on-disk site-packages directories for the environment.
func findSitePackages(scope *os.Root, version string, kind EnvKind) (results []FindSitePackagesResult) {
	numFound := 0
	request := func(req string) bool {
		found := false
		// fs.Glob() requires / for the separator, regardless of OS.
		dirnames, err := fs.Glob(scope.FS(), filepath.ToSlash(req))
		if err != nil {
			results = append(results, FindSitePackagesResult{req, "", err})
		} else if len(dirnames) == 0 {
			results = append(results, FindSitePackagesResult{req, "", nil})
		} else {
			for _, reldir := range dirnames {
				results = append(results, FindSitePackagesResult{req, filepath.FromSlash(reldir), nil})
				numFound += 1
				found = true
			}
		}
		return found
	}
	// Try the standard location first.
	site := getSitePackages("", version, "")
	if site != "" {
		request(site)
		if numFound == 0 && runtime.GOOS != "windows" {
			site64 := getSitePackages("", version, "lib64")
			if site64 != "" {
				request(site64)
			}
		}
	}
	// Fall back to matching any version, if applicable.
	if numFound == 0 {
		if kind == KindSystem {
			// The directory is necessarily version-specific.
			return
		}
		if runtime.GOOS != "windows" {
			if site == "" {
				for _, relfile := range []string{"lib/python*/site-packages", "lib64/python*/site-packages"} {
					// There should be at most one match.
					request(relfile)
				}
			}
		}
	}
	// Add in some extras.
	if numFound > 0 {
		if kind == KindSystem && runtime.GOOS == "linux" {
			// Linux distros may also have one or more dist-packages dirs.
			var name string
			for _, res := range results {
				if res.Err != nil {
					continue
				}
				name = extractVersionExeName(res.Path)
				if name != "" {
					break
				}
			}
			if name == "" && version != "" {
				name = getVersionExeName(version, "", "")
			}
			if name != "" {
				relfile := filepath.Join("local/lib", name, "dist-packages")
				if !request(relfile) {
					relfile = filepath.Join("local/lib64", name, "dist-packages")
					request(relfile)
				}
			}
			// XXX Include the shared dist-packages?
			//if !request("lib/python3/dist-packages") {
			//    request("lib64/python3/dist-packages")
			//}
		}
	}
	return
}

// siteModified returns the latest modification time of the env's
// site-packages directories. A directory's time changes whenever an entry
// is added or removed, so installing, upgrading or removing a package
// updates it. Unreadable locations are skipped.
func siteModified(scope *os.Root, modified time.Time, kind EnvKind) time.Time {
	for _, res := range findSitePackages(scope, "", kind) {
		if res.Err != nil {
			continue
		}
		site := res.Path
		if site == "" {
			continue
		}
		info, err := fs.Stat(scope.FS(), filepath.ToSlash(site))
		if err != nil {
			continue
		}
		ts := info.ModTime()
		if ts.After(modified) {
			modified = ts
		}
	}
	return modified
}

// isSystemInstallation determines if the given python executable
// is a system-installed Python.
func isSystemInstallation(exe string) bool {
	if exe == "" {
		return false
	} else if runtime.GOOS == "windows" {
		// Windows doesn't have one.
		return false
	} else if runtime.GOOS == "darwin" {
		// MacOS doesn't have one?
		return false
	} else if runtime.GOOS == "linux" {
		prefix := getGlobalPrefix(exe)
		if prefix == "/usr" || prefix == "/usr/local" {
			return true
		}
		return false
	} else {
		// We don't try to guess for anything else.
		return false
	}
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

// getVersionFromCommonFiles reads standard files looking for the Python version.
func getVersionFromCommonFiles(scope *os.Root, name string, kind EnvKind) (version string, err error) {
	// XXX Figure it out some other way.  That might include scanning
	// the Python binary or prefix/lib/config/Makefile.
	return
}

// identifyBase runs the given python executable and returns its version
// and base env executable.
func identifyBase(exe string, execPython bool) (baseExe string, version string, err error) {
	if exe == "" {
		// XXX Fail?
		return "", "", nil
	}
	if execPython {
		baseExe, version, err = getBaseFromCLI(exe)
		if err == nil {
			return
		}
	}
	// XXX Figure it out some other way?
	return "", "", nil
}

// getBaseFromCLI runs the given python executable and returns its version
// and base env executable.
func getBaseFromCLI(exe string) (baseExe string, version string, err error) {
	if exe == "" {
		// XXX Fail?
		return "", "", nil
	}
	// Ask the Python executable.
	cmd := exec.Command(exe, "-c", "import sys; print(sys.base_prefix, sys.version, sep='|;')")
	line, err := cmd.Output()
	if err != nil {
		return "", "", nil
	}
	// We don't check if it exists.  The caller can do that.
	parts := strings.Split(string(line), "|;")
	if len(parts) != 2 {
		// XXX Fail?
		return "", "", nil
	}
	basePrefix, versionStr := parts[0], parts[1]
	version = strings.Fields(versionStr)[0]
	name := extractVersionExeName(exe)
	if name == "" && version != "" {
		name = getVersionExeName(version, "", "")
	}
	return getGlobalExe(basePrefix, name), version, nil
}

// readVenvCfg reads the given pyvenv.cfg file and returns the contained
// version and base env python executable, if identified therein.
func readVenvCfg(scope *os.Root, filename string) (baseExe string, version string, err error) {
	if filename == "" {
		// XXX Fail?
		return "", "", nil
	}

	relfile := filename
	if scope == nil {
		prefix, name := filepath.Split(filename)
		if name != pyvenvMarker {
			return "", "", nil
		}
		opened, err := os.OpenRoot(prefix)
		if errors.Is(err, fs.ErrNotExist) {
			return "", "", nil
		} else if err != nil {
			return "", "", err
		}
		defer func() { _ = opened.Close() }()
		scope = opened
		relfile = name
	} else if filepath.IsAbs(relfile) {
		rel, err := filepath.Rel(scope.Name(), relfile)
		if err != nil {
			return "", "", err
		}
		relfile = rel
	}
	infile, err := scope.Open(relfile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	} else if err != nil {
		return "", "", err
	}
	defer func() { _ = infile.Close() }()

	cfg, err := readSimpleIni(infile)
	if err != nil {
		return "", "", err
	}
	version = cfg["version"]
	baseExe = cfg["executable"]
	if baseExe == "" && version != "" {
		binDir := cfg["home"]
		basePrefix := filepath.Dir(binDir)
		if basePrefix != "" {
			name := getVersionExeName(version, "", "")
			baseExe = getGlobalExe(basePrefix, name)
		}
	}
	// XXX Normalize baseExe?
	return baseExe, version, nil
}

// readSimpleIni parses the content of the given .ini file.
func readSimpleIni(infile *os.File) (map[string]string, error) {
	if infile == nil {
		// XXX Fail?
		return nil, nil
	}

	data := make(map[string]string)
	reader := bufio.NewReader(infile)
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				if key != "" {
					data[key] = value
				}
			}
		}
		if err != nil {
			break
		}
	}
	return data, nil
}
