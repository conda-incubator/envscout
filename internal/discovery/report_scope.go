package discovery

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const reportProbeLimit = 65_536

var errReportScope = errors.New("path cannot be probed within discovery scope")

type reportScopeKey struct{}

type reportRoot struct {
	info   fs.FileInfo
	device rootDevice
}

// ReportScope authorizes bounded, nonrecursive probes after local discovery.
// Use it sequentially after the walk or known-location search returns.
type ReportScope struct {
	ctx       context.Context
	roots     map[string]reportRoot
	requested []string
	known     bool
	cwd       string
	remaining int
}

// WithReportScope records roots admitted by discovery without changing the report.
func WithReportScope(ctx context.Context) (context.Context, *ReportScope) {
	scope := &ReportScope{ctx: ctx, roots: make(map[string]reportRoot), remaining: reportProbeLimit}
	return context.WithValue(ctx, reportScopeKey{}, scope), scope
}

func reportScopeFrom(ctx context.Context) *ReportScope {
	scope, _ := ctx.Value(reportScopeKey{}).(*ReportScope)
	return scope
}

// KnownAnchor returns the working directory recorded during known-location discovery.
func (s *ReportScope) KnownAnchor() string { return s.cwd }

// ProbesUsed counts budgeted path steps and file probes, including misses.
func (s *ReportScope) ProbesUsed() int { return reportProbeLimit - s.remaining }

func (s *ReportScope) take() bool {
	if s.remaining <= 0 || s.ctx.Err() != nil {
		return false
	}
	s.remaining--
	return true
}

// OpenDirectory opens a verified directory without following links below its
// anchor. Explicit discovery uses an admitted root. For known locations, callers
// must supply an anchor from the working directory or a fixed discovered layout,
// never an anchor selected by metadata inside an environment.
func (s *ReportScope) OpenDirectory(path, knownAnchor string) (*ReportDirectory, error) {
	if !s.take() || !filepath.IsAbs(path) {
		return nil, errReportScope
	}
	anchor, seed, ok := s.reportAnchor(path, knownAnchor)
	if !ok || excluded(s.ctx, anchor, path, s.requested...) || (s.known && excluded(s.ctx, s.cwd, path)) {
		return nil, errReportScope
	}
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, errReportScope
	}
	dir := &ReportDirectory{Root: root, scope: s, path: anchor, device: seed.device}
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(seed.info, info) || !seed.device.same(anchor, info) || !dir.descend(path) {
		_ = dir.Close()
		return nil, errReportScope
	}
	return dir, nil
}

func (s *ReportScope) reportAnchor(path, knownAnchor string) (string, reportRoot, bool) {
	if s.known {
		rel, err := filepath.Rel(knownAnchor, path)
		if !filepath.IsAbs(knownAnchor) || err != nil || !filepath.IsLocal(rel) {
			return "", reportRoot{}, false
		}
		if root, ok := s.roots[knownAnchor]; ok {
			return knownAnchor, root, true
		}
		if excluded(s.ctx, s.cwd, knownAnchor) {
			return "", reportRoot{}, false
		}
		info, err := os.Lstat(knownAnchor)
		if err != nil || !info.IsDir() {
			return "", reportRoot{}, false
		}
		device, ok := newRootDevice(knownAnchor, info)
		root := reportRoot{info: info, device: device}
		if ok {
			s.roots[knownAnchor] = root
		}
		return knownAnchor, root, ok
	}
	for current := path; s.take(); current = filepath.Dir(current) {
		if root, ok := s.roots[current]; ok {
			return current, root, true
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return "", reportRoot{}, false
}

// ReportDirectory is a scoped handle for direct, same-device reporting probes.
type ReportDirectory struct {
	*os.Root
	scope  *ReportScope
	path   string
	device rootDevice
}

func (d *ReportDirectory) descend(path string) bool {
	rel, err := filepath.Rel(d.path, path)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	if rel == "." {
		return true
	}
	for name := range strings.SplitSeq(rel, string(filepath.Separator)) {
		absolute := filepath.Join(d.path, name)
		if !d.scope.take() || (!d.scope.known && pruneDirectory(absolute, name)) {
			return false
		}
		info, err := d.Lstat(name)
		if err != nil || !info.IsDir() || !d.device.same(absolute, info) {
			return false
		}
		next, err := d.OpenRoot(name)
		if err != nil {
			return false
		}
		opened, err := next.Stat(".")
		if err != nil || !os.SameFile(info, opened) || (!d.scope.known && name == "pkgs" && reportPackageCache(d.Root, next)) {
			_ = next.Close()
			return false
		}
		_ = d.Close()
		d.Root, d.path = next, absolute
	}
	return true
}

func reportPackageCache(parent, dir *os.Root) bool {
	if info, err := parent.Lstat("conda-meta"); err == nil && info.IsDir() {
		return true
	}
	info, err := dir.Lstat("urls.txt")
	return err == nil && info.Mode().IsRegular()
}

// StatFile inspects a direct child without following a link or crossing a device.
// Only a missing child of a verified directory returns fs.ErrNotExist.
func (d *ReportDirectory) StatFile(name string) (fs.FileInfo, error) {
	if !d.scope.take() || name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, errReportScope
	}
	info, err := d.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !d.device.same(filepath.Join(d.path, name), info) {
		return nil, errReportScope
	}
	return info, nil
}
