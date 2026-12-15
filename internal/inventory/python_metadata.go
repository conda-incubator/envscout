package inventory

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/conda-incubator/envscout/internal/discovery"
)

const (
	venvConfigByteLimit = 64 << 10
	venvLibEntryLimit   = 256
)

var pythonVersion = regexp.MustCompile(`^([0-9]+\.[0-9]+)(?:\.[0-9]+)?(?:(?:a|b|rc)[0-9]+)?\+?$`)
var pythonLibDir = regexp.MustCompile(`^python[0-9]+\.[0-9]+t?$`)

// EnrichLocalEnvironments adds best-effort Python metadata to discovered host
// prefixes. It does not change their identity or inspection status.
func EnrichLocalEnvironments(ctx context.Context, envs []discovery.Environment) {
	for i := range envs {
		if ctx.Err() != nil {
			return
		}
		enrichLocalPython(ctx, &envs[i])
	}
}

func enrichLocalPython(ctx context.Context, env *discovery.Environment) {
	root, err := os.OpenRoot(env.Path)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()

	var version string
	switch env.Kind {
	case discovery.KindVenv:
		version, env.Base = venvPythonMetadata(ctx, root)
	case discovery.KindConda:
		version = condaPythonVersion(ctx, root)
	default:
		return
	}
	majorMinor := ""
	if match := pythonVersion.FindStringSubmatch(version); match != nil {
		env.Version, majorMinor = version, match[1]
	}

	var launchers, sites []string
	if runtime.GOOS == "windows" {
		launchers = []string{"python.exe"}
		if env.Kind == discovery.KindVenv {
			launchers = []string{filepath.Join("Scripts", "python.exe")}
		}
		sites = []string{filepath.Join("Lib", "site-packages")}
	} else {
		launchers = []string{"bin/python", "bin/python3"}
		if majorMinor != "" {
			launchers = append(launchers, "bin/python"+majorMinor, "bin/python"+majorMinor+"t")
			for _, lib := range []string{"lib", "lib64"} {
				for _, abi := range []string{"", "t"} {
					sites = append(sites, filepath.Join(lib, "python"+majorMinor+abi, "site-packages"))
				}
			}
		} else if env.Kind == discovery.KindVenv {
			sites = versionlessVenvSites(ctx, root)
		}
	}
	for _, name := range launchers {
		if ctx.Err() != nil {
			return
		}
		if info, err := root.Stat(name); err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0o111 != 0) {
			env.Executable = filepath.Join(env.Path, name)
			break
		}
	}
	var selected os.FileInfo
	var site string
	for _, name := range sites {
		if ctx.Err() != nil {
			return
		}
		info, err := root.Stat(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return
		}
		if err == nil && info.IsDir() {
			if selected == nil {
				selected = info
				site = name
			} else if !os.SameFile(selected, info) {
				return
			}
		}
	}
	if site != "" {
		env.SitePackages = filepath.Join(env.Path, site)
	}
}

// versionlessVenvSites checks the immediate library directories without inferring
// a Python version or searching installed packages.
func versionlessVenvSites(ctx context.Context, root *os.Root) []string {
	var sites []string
	for _, lib := range []string{"lib", "lib64"} {
		if ctx.Err() != nil {
			return nil
		}
		info, err := root.Stat(lib)
		if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
			continue
		}
		if err != nil {
			return nil
		}
		dir, err := root.OpenRoot(lib)
		if err != nil {
			return nil
		}
		files, err := dir.Open(".")
		_ = dir.Close()
		if err != nil {
			return nil
		}
		entries, err := files.ReadDir(venvLibEntryLimit + 1)
		_ = files.Close()
		if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > venvLibEntryLimit {
			return nil
		}
		for _, entry := range entries {
			if pythonLibDir.MatchString(entry.Name()) {
				sites = append(sites, filepath.Join(lib, entry.Name(), "site-packages"))
			}
		}
	}
	return sites
}

func venvPythonMetadata(ctx context.Context, root *os.Root) (version, base string) {
	data, ok := readPythonMetadata(ctx, root, "pyvenv.cfg", venvConfigByteLimit)
	if !ok {
		return "", ""
	}
	fields := make(map[string]string)
	for line := range strings.Lines(string(data)) {
		key, val, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "version", "version_info", "executable", "base-executable":
			if previous, exists := fields[key]; exists && previous != val {
				return "", ""
			}
			fields[key] = val
		}
	}
	base = fields["base-executable"]
	if base == "" {
		base = fields["executable"]
	}
	if !filepath.IsAbs(base) || strings.ContainsRune(base, 0) {
		base = ""
	}
	version = fields["version"]
	if version == "" {
		version = strings.TrimSuffix(fields["version_info"], ".final.0")
	}
	return version, base
}

func condaPythonVersion(ctx context.Context, root *os.Root) string {
	info, err := root.Lstat("conda-meta")
	if err != nil || !info.IsDir() {
		return ""
	}
	meta, err := root.OpenRoot("conda-meta")
	if err != nil {
		return ""
	}
	defer func() { _ = meta.Close() }()
	opened, err := meta.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return ""
	}
	dir, err := meta.Open(".")
	if err != nil {
		return ""
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(condaRecordLimit + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > condaRecordLimit {
		return ""
	}
	var version string
	var remaining int64 = CondaRecordByteLimit
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ""
		}
		name := entry.Name()
		suffix, _ := strings.CutPrefix(name, "python-")
		candidate := name == "python.json" || (suffix != name && suffix != "" && suffix[0] >= '0' && suffix[0] <= '9' && strings.HasSuffix(name, ".json"))
		if !candidate || !entry.Type().IsRegular() {
			continue
		}
		data, ok := readPythonMetadata(ctx, meta, name, remaining)
		if !ok {
			return ""
		}
		remaining -= int64(len(data))
		record, err := ParseCondaRecord(data)
		if err != nil || record.Record.Name != "python" || !pythonVersion.MatchString(record.Record.Version) {
			continue
		}
		if version != "" && version != record.Record.Version {
			return ""
		}
		version = record.Record.Version
	}
	return version
}

// readPythonMetadata admits only a bounded regular file within the prefix.
func readPythonMetadata(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, false
	}
	return readBoundedMetadata(ctx, root, name, info, limit)
}

func readBoundedMetadata(ctx context.Context, root *os.Root, name string, info os.FileInfo, limit int64) ([]byte, bool) {
	if ctx.Err() != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > limit {
		return nil, false
	}
	f, err := openPythonMetadata(root, name)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() > limit {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(recordContextReader{ctx, f}, limit+1))
	return data, err == nil && ctx.Err() == nil && int64(len(data)) <= limit
}
