package inventory

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/conda-incubator/envscout/internal/discovery"
)

const (
	lockMarkerLimit    = 64 << 10
	lockManifestLimit  = 256 << 10
	lockfileReadBudget = 8 << 20
	lockfileLayout     = "layout"
	lockfileDeclared   = "declared"
)

// LockfileCandidate is an observed lockfile and the basis for associating it.
type LockfileCandidate struct {
	Path  string `json:"path"`
	Basis string `json:"basis"`
}

// LockfileAssociation reports an observed link, not installation provenance.
// A nil state denotes unknown, incomplete, or ambiguous rather than absence.
type LockfileAssociation struct {
	HasAssociatedLockfile *bool               `json:"has_associated_lockfile"`
	Path                  string              `json:"lockfile_path,omitempty"`
	Basis                 string              `json:"lockfile_basis,omitempty"`
	Candidates            []LockfileCandidate `json:"lockfile_candidates,omitempty"`
}

type lockfileState uint8

const (
	lockUnknown lockfileState = iota
	lockAbsent
	lockPresent
)

// LocalLockfiles checks named paths for environments already discovered locally.
// It neither lists directories nor reads lockfile contents. Its results are
// positionally aligned with envs, including unchecked entries after cancellation.
// It also returns the number of marker and manifest bytes read.
func LocalLockfiles(ctx context.Context, scope *discovery.ReportScope, envs []discovery.Environment) ([]LockfileAssociation, int64) {
	results := make([]LockfileAssociation, len(envs))
	p := lockfileProbe{ctx: ctx, scope: scope, remaining: lockfileReadBudget,
		pixi: make(map[string]lockfileState), workspaces: make(map[string]workspaceLocks), python: make(map[pythonProjectKey]lockEvidence)}
	for i, env := range envs {
		if ctx.Err() != nil {
			break
		}
		var evidence lockEvidence
		switch env.Kind {
		case discovery.KindConda:
			evidence = p.condaLocks(env.Path)
		case discovery.KindVenv:
			evidence = p.venvLocks(env.Path)
		}
		if ctx.Err() == nil {
			results[i] = evidence.association()
		}
	}
	return results, lockfileReadBudget - p.remaining
}

type lockfileProbe struct {
	ctx        context.Context
	scope      *discovery.ReportScope
	remaining  int64
	pixi       map[string]lockfileState
	workspaces map[string]workspaceLocks
	python     map[pythonProjectKey]lockEvidence
}

type lockEvidence struct {
	project    string
	incomplete bool
	candidates []LockfileCandidate
}

func (e lockEvidence) association() LockfileAssociation {
	if len(e.candidates) > 1 {
		slices.SortFunc(e.candidates, func(a, b LockfileCandidate) int { return strings.Compare(a.Path, b.Path) })
		return LockfileAssociation{Candidates: e.candidates}
	}
	if e.incomplete || e.project == "" {
		return LockfileAssociation{}
	}
	found := len(e.candidates) == 1
	result := LockfileAssociation{HasAssociatedLockfile: &found}
	if found {
		result.Path, result.Basis = e.candidates[0].Path, e.candidates[0].Basis
	}
	return result
}

func (e *lockEvidence) add(path, basis string, state lockfileState) {
	switch state {
	case lockUnknown:
		e.incomplete = true
	case lockPresent:
		for i, candidate := range e.candidates {
			if sameProjectPath(candidate.Path, path) {
				if basis == lockfileDeclared {
					e.candidates[i].Basis = basis
				}
				return
			}
		}
		e.candidates = append(e.candidates, LockfileCandidate{Path: path, Basis: basis})
	}
}

func sameProjectPath(a, b string) bool {
	rel, err := filepath.Rel(a, b)
	return err == nil && rel == "."
}

func lockfileOnDisk(dir *discovery.ReportDirectory, name string) lockfileState {
	info, err := dir.StatFile(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return lockAbsent
	case err == nil && info.Size() > 0:
		return lockPresent
	default:
		return lockUnknown
	}
}

func (p *lockfileProbe) read(dir *discovery.ReportDirectory, name string, limit int64) ([]byte, lockfileState) {
	info, err := dir.StatFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, lockAbsent
	}
	if err != nil || p.remaining <= 0 {
		return nil, lockUnknown
	}
	// Leave room for the overflow byte used to detect a growing file.
	data, ok := readBoundedMetadata(p.ctx, dir.Root, name, info, min(limit, p.remaining-1))
	p.remaining -= int64(len(data))
	if !ok {
		return nil, lockUnknown
	}
	return data, lockPresent
}

// A declared path may select a destination within scope, never its own scope.
func declaredLockPath(path string) bool {
	if !filepath.IsAbs(path) || !utf8.ValidString(path) || strings.ContainsFunc(path, unicode.IsControl) {
		return false
	}
	volume := filepath.VolumeName(path)
	if volume != "" && (len(volume) != 2 || volume[1] != ':') {
		return false
	}
	for _, part := range strings.FieldsFunc(path[len(volume):], func(r rune) bool { return r < 128 && os.IsPathSeparator(uint8(r)) }) {
		if part == "." || !filepath.IsLocal(part) || (volume != "" && strings.TrimRight(part, ". ") != part) {
			return false
		}
	}
	return true
}

func (p *lockfileProbe) condaLocks(prefix string) lockEvidence {
	project := condaWorkspaceRoot(prefix)
	anchor := prefix
	if project != "" {
		anchor = project
	}
	meta, err := p.scope.OpenDirectory(filepath.Join(prefix, "conda-meta"), anchor)
	if err != nil {
		return lockEvidence{}
	}
	contents, state := p.read(meta, "pixi", lockMarkerLimit)
	_ = meta.Close()
	switch state {
	case lockPresent:
		marker, err := parsePixiMarker(contents, false)
		if err != nil || !declaredLockPath(marker.ManifestPath) {
			return lockEvidence{}
		}
		return p.pixiLocks(filepath.Clean(marker.ManifestPath))
	case lockAbsent:
		return p.workspaceLocks(project, filepath.Base(prefix))
	default:
		return lockEvidence{}
	}
}

func (p *lockfileProbe) pixiLocks(manifest string) lockEvidence {
	project := filepath.Dir(manifest)
	state, cached := p.pixi[manifest]
	if !cached {
		dir, err := p.scope.OpenDirectory(project, p.scope.KnownAnchor())
		if err == nil {
			if lockfileOnDisk(dir, filepath.Base(manifest)) == lockPresent {
				state = lockfileOnDisk(dir, "pixi.lock")
			}
			_ = dir.Close()
		}
		p.pixi[manifest] = state
	}
	e := lockEvidence{project: project}
	e.add(filepath.Join(project, "pixi.lock"), lockfileDeclared, state)
	return e
}

type pythonProjectKey struct {
	path   string
	direct bool // true for a declared Pipenv project; false for a .venv layout
}

func (p *lockfileProbe) venvLocks(prefix string) lockEvidence {
	anchor := prefix
	layout := ""
	if filepath.Base(prefix) == ".venv" {
		layout = filepath.Dir(prefix)
		anchor = layout
	}
	dir, err := p.scope.OpenDirectory(prefix, anchor)
	if err != nil {
		return lockEvidence{}
	}
	data, marker := p.read(dir, ".project", lockMarkerLimit)
	_ = dir.Close()
	var result lockEvidence
	if layout != "" {
		evidence := p.pythonLocks(pythonProjectKey{path: layout})
		result = evidence
		result.candidates = slices.Clone(evidence.candidates)
	}
	if marker == lockAbsent {
		return result
	}
	declared := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if marker != lockPresent || !declaredLockPath(declared) {
		result.incomplete = true
		return result
	}
	linked := p.pythonLocks(pythonProjectKey{path: filepath.Clean(declared), direct: true})
	result.incomplete = result.incomplete || linked.incomplete || linked.project == "" ||
		(result.project != "" && !sameProjectPath(result.project, linked.project))
	if result.project == "" {
		result.project = linked.project
	}
	for _, candidate := range linked.candidates {
		result.add(candidate.Path, candidate.Basis, lockPresent)
	}
	return result
}

func (p *lockfileProbe) pythonLocks(key pythonProjectKey) lockEvidence {
	if result, ok := p.python[key]; ok {
		return result
	}
	anchor, basis := key.path, lockfileLayout
	if key.direct {
		anchor, basis = p.scope.KnownAnchor(), lockfileDeclared
	}
	var result lockEvidence
	dir, err := p.scope.OpenDirectory(key.path, anchor)
	if err != nil {
		result.incomplete = true
	} else {
		defer func() { _ = dir.Close() }()
		check := func(manifest string, locks ...string) {
			switch lockfileOnDisk(dir, manifest) {
			case lockPresent:
				result.project = key.path
				for _, lock := range locks {
					result.add(filepath.Join(key.path, lock), basis, lockfileOnDisk(dir, lock))
				}
			case lockUnknown:
				result.incomplete = true
			}
		}
		if !key.direct {
			check("pyproject.toml", "uv.lock", "poetry.lock")
		}
		check("Pipfile", "Pipfile.lock")
	}
	p.python[key] = result
	return result
}
