package discovery

import "time"

// Environment kinds. Kind is set on every discovered environment.
const (
	KindConda = "conda"
	KindVenv  = "venv"
)

// Environment is an installed prefix; Name is its directory name, not a registry alias.
// Revision is conda history only and is always nil for venvs. Created and Modified
// are approximate and omitted when unknown, for example on image environments.
// Local inventory may add optional Python fields. Base is a path declared by the
// venv configuration, not a verified installation or a Conda base environment.
type Environment struct {
	Name         string    `json:"name"`
	Path         string    `json:"path"`
	Kind         string    `json:"kind"`
	Revision     *int      `json:"revision"`
	Created      time.Time `json:"created,omitzero"`
	Modified     time.Time `json:"modified,omitzero"`
	Version      string    `json:"version,omitempty"`
	Executable   string    `json:"executable,omitempty"`
	SitePackages string    `json:"sitePackages,omitempty"`
	Base         string    `json:"base,omitempty"`
}
