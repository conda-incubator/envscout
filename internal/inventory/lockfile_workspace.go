package inventory

import (
	"path/filepath"

	"github.com/BurntSushi/toml"
	"github.com/conda-incubator/envscout/internal/discovery"
)

type workspaceManifest struct {
	Workspace *struct {
		EnvsDir *string `toml:"envs-dir"`
	} `toml:"workspace"`
	Environments map[string]any `toml:"environments"`
}

type workspaceLocks struct {
	manifest workspaceManifest
	state    lockfileState
}

func condaWorkspaceRoot(prefix string) string {
	envs := filepath.Dir(prefix)
	stateDir := filepath.Dir(envs)
	if filepath.Base(envs) != "envs" || filepath.Base(stateDir) != ".conda" {
		return ""
	}
	return filepath.Dir(stateDir)
}

func (p *lockfileProbe) workspaceLocks(project, name string) lockEvidence {
	if project == "" {
		return lockEvidence{}
	}
	locks, ok := p.workspaces[project]
	if !ok {
		dir, err := p.scope.OpenDirectory(project, project)
		if err == nil {
			locks.manifest = p.workspaceManifest(dir)
			if locks.manifest.Workspace != nil {
				locks.state = lockfileOnDisk(dir, "conda.lock")
			}
			_ = dir.Close()
		}
		p.workspaces[project] = locks
	}
	if !locks.manifest.contains(name) {
		return lockEvidence{}
	}
	result := lockEvidence{project: project}
	result.add(filepath.Join(project, "conda.lock"), lockfileLayout, locks.state)
	return result
}

func (m workspaceManifest) contains(name string) bool {
	if m.Workspace == nil {
		return false
	}
	if dir := m.Workspace.EnvsDir; dir != nil && filepath.Clean(filepath.FromSlash(*dir)) != filepath.Join(".conda", "envs") {
		return false
	}
	if len(m.Environments) == 0 {
		return name == "default"
	}
	switch m.Environments[name].(type) {
	case []any, []string, map[string]any:
		return true
	default:
		return false
	}
}

func (p *lockfileProbe) workspaceManifest(dir *discovery.ReportDirectory) workspaceManifest {
	data, state := p.read(dir, "conda.toml", lockManifestLimit)
	if state == lockUnknown {
		return workspaceManifest{}
	}
	if state == lockPresent {
		var manifest workspaceManifest
		if _, err := toml.Decode(string(data), &manifest); err != nil {
			return workspaceManifest{}
		}
		if manifest.Workspace != nil {
			return manifest
		}
		// A valid tasks-only conda.toml is not a workspace manifest.
	}
	// conda-workspaces considers pixi.toml before pyproject.toml. Its Pixi
	// compatibility manifest is not implemented by this reporter.
	if lockfileOnDisk(dir, "pixi.toml") != lockAbsent {
		return workspaceManifest{}
	}
	data, state = p.read(dir, "pyproject.toml", lockManifestLimit)
	if state != lockPresent {
		return workspaceManifest{}
	}
	var embedded struct {
		Tool struct {
			Conda workspaceManifest `toml:"conda"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(data), &embedded); err != nil {
		return workspaceManifest{}
	}
	return embedded.Tool.Conda
}
