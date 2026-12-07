package discovery

import (
	"os"
	"path/filepath"
	"time"
)

// Environment kinds. Kind is set on every discovered environment.
const (
	KindConda = "conda"
	KindVenv  = "venv"
)

// Environment is a Python installation.
//
// Kind:        KindConda or KindVenv (or one of the global kinds)
// Name:        for virtual environments, the directory name, not a registry alias;
// |            the name is omitted for global environments
// Path:        identifies the environment uniquely; for virtual environments
// |            it is the prefix and for global environments it is the executable
// Revision:    conda history only and is always nil for venvs
// Created:     indicates approximately when the environment was created
// Modified:    when the environment was last changed, including when installed dist
// |            packages were changed
//
// All but the first two fields may be empty/zero, indicating they are not known
// (for example, the timestamps for image environments). Those are omitted
// from JSON output.
// XXX Rename Revision to CondaRevision?
type Environment struct {
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	Kind     string    `json:"kind"`
	Revision *int      `json:"revision,omitzero"`
	Created  time.Time `json:"created,omitzero"`
	Modified time.Time `json:"modified,omitzero"`
}
