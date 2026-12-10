// Package evidence contains source-qualified facts, not policy decisions.
// Request selects collectors by Cap* names. Coverage is Complete, Partial, or
// NotCollected; Issue records collection gaps rather than policy findings.
// Callers supply source inputs and own context cancellation.
package evidence

import (
	"errors"
	"io/fs"
	"time"

	"github.com/conda-incubator/envscout/internal/discovery"
	"github.com/conda-incubator/envscout/internal/imageinput"
	"github.com/conda-incubator/envscout/internal/inventory"
	gorattler "github.com/conda-incubator/go-rattler"
)

// Complete and the other coverage constants describe collection completeness.
const (
	Complete     = "complete"
	Partial      = "partial"
	NotCollected = "not_collected"
)

// CapPrefixes and the other Cap* names are shared by requests, coverage and lint rules.
const (
	CapPrefixes              = "prefixes"
	CapHistory               = "history"
	CapProjectAssociation    = "project-association"
	CapCondaRecords          = "conda-records"
	CapPythonDistributions   = "python-distributions"
	CapHostCache             = "host-cache"
	CapInstalledLock         = "installed-lock"
	CapManifestLock          = "manifest-lock"
	CapFinalCache            = "final-cache"
	CapCacheLinkDependencies = "cache-link-dependencies"
	CapToolingPrefix         = "tooling-prefix"
	CapRuntimeConfig         = "runtime-config"
	CapLayerRetention        = "layer-retention"
	CapOSPackageTools        = "os-package-tools"
	CapShellTools            = "shell-tools"
)

// Issue records a source or capability collection gap, not a policy finding.
type Issue struct {
	Capability   string `json:"capability"`
	Path         string `json:"path"`
	Message      string `json:"message"`
	AccessDenied bool   `json:"access_denied,omitempty"`
}

// Artifact describes observed content. Bytes are logical payload bytes, not savings.
type Artifact struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"`
	Bytes      int64  `json:"payload_bytes,omitempty"`
	Layer      int    `json:"layer,omitempty"`
	DiffID     string `json:"diff_id,omitempty"`
	BlobDigest string `json:"compressed_digest,omitempty"`
	LayerBytes int64  `json:"compressed_layer_bytes,omitempty"`
	Reference  string `json:"reference,omitempty"`
}

// Prefix holds observed environment metadata and any collected conda records.
type Prefix struct {
	Kind     discovery.EnvKind `json:"kind,omitempty"`
	Path     string            `json:"path"`
	Revision *int              `json:"revision"`
	Tooling  bool              `json:"tooling"`
	// CondaBase identifies a conda installation root from local installer metadata.
	CondaBase bool `json:"-"`
	// Records retain canonical metadata and its source path, never inferred packages.
	Records        []inventory.CondaRecord `json:"-"`
	RecordCoverage string                  `json:"record_coverage,omitempty"`
}

// PythonDistribution is an installed Python distribution cataloged by Syft.
// OwnedBy names the conda record owning its distribution metadata, when present.
type PythonDistribution struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	OwnedBy string `json:"owned_by,omitempty"`
}

// LockComparison compares installed conda metadata only, not files or manifests.
type LockComparison struct {
	Path        string                `json:"path"`
	Prefix      string                `json:"prefix"`
	Environment string                `json:"environment"`
	Subdir      string                `json:"subdir"`
	Report      *gorattler.SyncReport `json:"report,omitempty"`
	Reason      string                `json:"reason,omitempty"`
}

// Project records project association and observed lock presence.
type Project struct {
	Path       string `json:"path"`
	Associated bool   `json:"associated"`
	LockPath   string `json:"lock_path,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Target groups source identity, observed facts, coverage and collection issues.
type Target struct {
	ID                 string               `json:"id"`
	Kind               string               `json:"kind"` // dir or oci-archive
	Input              string               `json:"input"`
	Roots              []string             `json:"roots,omitempty"`
	Image              *imageinput.Identity `json:"image,omitempty"`
	Prefixes           []Prefix             `json:"prefixes"`
	Archives           []Artifact           `json:"download_archives"`
	Extracted          []Artifact           `json:"extracted_cache"`
	Tools              []Artifact           `json:"os_package_tools"`
	Shells             []Artifact           `json:"shell_tools"`
	Retained           []Artifact           `json:"retained_cache"`
	RuntimePrefix      string               `json:"runtime_prefix,omitempty"`
	RuntimeUsesTooling bool                 `json:"runtime_uses_tooling"`
	CacheLinked        bool                 `json:"cache_linked"`
	Project            *Project             `json:"project,omitempty"`
	Python             []PythonDistribution `json:"python_distributions,omitempty"`
	Lock               *LockComparison      `json:"lock_comparison,omitempty"`
	Coverage           map[string]string    `json:"coverage"`
	Issues             []Issue              `json:"issues"`
}

// Snapshot groups collected targets and issues with their collection start time.
type Snapshot struct {
	Started    time.Time          `json:"started_at"`
	Targets    []Target           `json:"targets"`
	Issues     []Issue            `json:"issues"`
	Inspection *InspectionSummary `json:"inspection,omitempty"`
}

// InspectionSummary counts local collection results, independently of rule findings.
// AccessErrors counts permission-denied errors, not malformed or linked evidence.
type InspectionSummary struct {
	Found           int `json:"found"`
	Inspected       int `json:"inspected"`
	Failed          int `json:"failed"`
	AccessErrors    int `json:"access_errors"`
	DiscoveryIssues int `json:"discovery_issues"`
}

// Request chooses collectors before I/O. All filesystem reads must remain bounded.
type Request struct {
	Capabilities           []string
	VirtualenvCapabilities []string
	RuntimePrefix          string
	Project                string
}

// ForEnvironment selects only the evidence supported for this environment kind.
func (r Request) ForEnvironment(kind discovery.EnvKind) Request {
	if kind == discovery.KindVenv {
		r.Capabilities = r.VirtualenvCapabilities
	}
	return r
}

// IsVirtualenv reports whether the target is a directory with one virtualenv prefix.
func (t Target) IsVirtualenv() bool {
	return t.Kind == "dir" && len(t.Prefixes) == 1 && t.Prefixes[0].Kind == discovery.KindVenv
}

func (t *Target) markCollectedPartial() {
	for capability, state := range t.Coverage {
		if state != NotCollected {
			t.Coverage[capability] = Partial
		}
	}
}

func (t *Target) initCoverage(req Request, capabilities []string) {
	for _, capability := range capabilities {
		t.Coverage[capability] = NotCollected
		if Requested(req, capability) {
			t.Coverage[capability] = Complete
		}
	}
}

// Coverage degrades even when the issue is dropped; only retained causes are inspected.
func (t *Target) recordIssue(capability, path, message string, limit int, causes ...error) bool {
	t.Coverage[capability] = Partial
	if len(t.Issues) >= limit {
		return false
	}
	issue := Issue{Capability: capability, Path: path, Message: message}
	for _, err := range causes {
		issue.AccessDenied = issue.AccessDenied || errors.Is(err, fs.ErrPermission)
	}
	t.Issues = append(t.Issues, issue)
	return true
}

// Requested reports whether capability is in r.Capabilities.
func Requested(r Request, capability string) bool {
	for _, c := range r.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}
