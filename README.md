# envscout

**Discovery, inventory, and linting** for Python and conda environments and container images.

> [!NOTE]
> Experimental software under incubation.

See [Architecture](docs/architecture.md) for components, source boundaries and command workflows.

Building requires Go 1.27.3+, Rust/Cargo, Make, and a C compiler.

```sh
make build
source <(./envscout completion zsh)
./envscout find
./envscout find --format json
./envscout find /path/to/environments
./envscout scan /path/to/environments
./envscout scan --format json --output-dir /path/to/reports /path/to/environments
./envscout lint /path/to/environments
./envscout lint --list-rules
./envscout --help
```

SBOMs go to `./sboms/` unless `--output-dir` selects another directory; existing files are never overwritten. Pixi environments also show a lock summary when available.

Existing regular SBOM files are counted as pre-existing, left untouched and not rescanned; they do not cause a failure exit. Their contents and freshness are not verified. Symlink or directory collisions and genuine scan errors still fail.

All commands support `--format text|json` and `--no-color`. Only `scan` accepts `--output-dir`. Flags may precede or follow the subcommand. Ctrl-C cancels the command.

With the default `--progress=auto`, interactive text scans and lint runs show discovery progress followed by work counts, a spinner, approximate remaining time and iterations/sec. Estimates use successful new scans or lint evidence passes, excluding discovery, prior lint validation, pre-existing skips and failures, and show "estimating" until a sample is available. Environment sizes and unfinished skips can change the estimate. In this mode JSON and redirected output have no live progress display.

Directory scan/lint also reports terminal status with `--osc-progress auto|7501|94|none` (default `auto`). Once discovery supplies a known work total, `auto` probes OSC 7501 for at most 100 ms and uses it when supported; otherwise it falls back to OSC 9;4 (`94`). Explicit `7501` or `94` skips probing. `none` disables terminal status without disabling the text progress line. Discovery itself, `find`, rule listing, OCI sources, JSON, redirected stderr and `TERM=dumb` emit no OSC status. Percentages count completed environment attempts, including failures and pre-existing SBOMs, not bytes or rules. OSC 7501 reports the final command result after lint evaluation and output; cancellation reports idle. OSC 9;4 is cleared on completion or cancellation.

Use `--debug` to see the requested/effective protocol and the probe or disable reason on stderr; JSON stdout remains unchanged. Probing never reads piped stdin, skips terminal input that is already queued and restores terminal settings while preserving Ctrl-C. Keys typed during the short probe window may be consumed, and terminal replies arriving after its deadline can remain in the input queue; `--osc-progress 7501`, `94` or `none` avoids input probing. Auto fallback to OSC 9;4 may conflict with terminals that interpret OSC 9 as a notification; select `none` to disable it. Terminal capabilities and multiplexer forwarding determine whether notifications are displayed.

For non-interactive clients, pass `--progress=json`. It works with pipes, replaces interactive progress (including OSC), and does not change stdout, SBOM files, or exit codes. For example, `envscout --progress=json lint --format=json /path/to/env` writes the report to stdout and lines like these to stderr:

```text
ENVSCOUT_PROGRESS {"v":1,"phase":"discovery","completed":null,"total":null}
ENVSCOUT_PROGRESS {"v":1,"phase":"inspection","completed":4,"total":12}
```

Read both streams while the process runs. Parse stderr records starting with `ENVSCOUT_PROGRESS` followed by a space; other lines are diagnostics. See the [progress schema](schemas/v1/progress.schema.json) for the payload fields and the [consumer guide](docs/json-contracts.md#progress) for interpreting updates. Reaching the phase total is not a success or completion signal.

Without roots, `find` checks known installation and configuration locations; it does not search the whole filesystem.

Directory `find` summarizes unreadable paths without failing; use `--verbose` for individual warnings. JSON output always includes the issue details.

Local `find` and `scan` recognize conda prefixes and virtualenvs with a `pyvenv.cfg` marker, including those created by uv, Poetry, virtualenv or `python -m venv`. Scans cover the selected prefix, not inherited system packages or external editable-install sources; empty virtualenvs are valid. OCI environment discovery remains conda-only. Virtualenv lint support is limited to rules that declare it, such as `ENV013` for `certifi`; unsupported enabled checks can report incomplete inspection (exit 2).

Local `find` and `scan` JSON reports can include optional Python metadata described by the [shared environment schema](schemas/v1/common.schema.json). `version` comes from `pyvenv.cfg` or a validated installed conda `python` record. `executable` and `sitePackages` identify observed entries at standard locations inside the prefix; neither proves what Python loads. An executable link out of the prefix is not followed. If a venv has no version, a single unambiguous `sitePackages` directory can still be reported without inferring the version. `base` is an absolute interpreter path explicitly declared in `pyvenv.cfg`, not a verified path or the conda base environment. This metadata does not appear in OCI reports, text output, or SBOM files. Envscout does not launch an interpreter to collect it.

Use `envscout find --format=json --lockfiles /path/to/project` to add lockfile associations to local JSON. The [find schema](schemas/v1/find.schema.json) defines these fields. They describe a project link or conventional layout, not how the environment was installed, whether the lockfile is current, or whether installed packages match it.

The supported layouts are Pixi's `conda-meta/pixi` link to the manifest beside `pixi.lock`; conda-workspaces' default `.conda/envs/<name>` layout with a native workspace manifest and `conda.lock`; project-local `.venv` beside `pyproject.toml` for `uv.lock` and `poetry.lock`; and Pipenv's local `.venv` or `.project` backlink to a project with `Pipfile` and `Pipfile.lock`. Custom environment layouts, Poetry's central cache names, and standalone `conda-lock.yml` installs do not establish a link by themselves. Only nonempty, regular, non-symlink lockfiles qualify; Envscout does not read their contents.

With explicit roots, the project must be inside an admitted root and outside exclusions. A prefix-only root cannot inspect a parent project. Without roots, fixed layouts can be checked for discovered prefixes, but declared project links must stay within the working directory. The check is bounded and does not start a second directory walk. Text, `scan`, `lint`, and OCI reports are unchanged.

Explicit-root searches do not follow symlinks or cross filesystem-device boundaries. They skip `.git`, `node_modules`, `__pycache__`, `site-packages`, and conda package caches unless those paths are supplied as roots. Scans run offline and retain successful SBOMs when other environments cannot be inspected.

On macOS, recursive discovery also skips the current user's `~/Library/CloudStorage` (File Provider services such as Google Drive, OneDrive and Dropbox) and `~/Library/Mobile Documents` (iCloud). Listing cloud directories can fetch remote metadata and block traversal, even without reading file contents. Supply a cloud directory or a folder inside it as an explicit root to opt in. This is location-based pruning, not detection of every cloud-backed folder; custom provider locations and cloud-synced Desktop/Documents folders may still need `--exclude`.

All three commands accept repeatable folder globs, for example `./envscout lint --rule ENV013 --exclude '.cache' --exclude '**/build' ~/`. Quote patterns; bare names match at any depth, `/` patterns are search-root relative (current directory for no-root `find`, `/` for images), and absolute paths also work. Matches are case-sensitive and skip entire subtrees, including explicit roots.

Exclusions apply only to discovery, not package files inside selected environments or whole-image SBOMs/image-wide lint evidence.

On macOS, [Transparency, Consent, and Control (TCC)](https://developer.apple.com/forums/thread/678819) can show a Files and Folders consent dialog for protected locations such as Documents, Desktop and Downloads. [Folder access can block until you respond](https://developer.apple.com/forums/thread/126430); approve access to continue, or use `--exclude 'Documents'` (repeatable) to avoid those folders during discovery. Exclusions do not prevent prompts from later access inside selected environments.

For OCI archives, specify a platform:

```sh
./envscout lint --source oci-archive --platform linux/amd64 --profile container-runtime image.tar
```

Use `--format json` for CI. Lint writes no SBOMs. Lint exit codes are 0 (below threshold), 1 (policy findings), 2 (input/inspection failure), and 130 (cancelled).

Run `make example-lint` for the container demo; Docker Buildx and network access are required. A lint failure is expected. `make lint-demo` runs offline fixtures without Docker.

Only scan trusted image archives; envscout is not a sandbox. Windows output inherits filesystem ACLs, so choose a restricted location for sensitive reports.

## JSON contracts

Pin the [Draft 2020-12 schema bundle](schemas/v1/) to the same tag or revision as the binary. See the [consumer guide](docs/json-contracts.md) for offline validation. `make test` validates actual CLI output against these schemas. SBOM files use their own format specifications.

| Output | Schema |
| --- | --- |
| Local `find --format=json`, with or without `--lockfiles` | [`find.schema.json`](schemas/v1/find.schema.json) |
| Local `scan --format=json` | [`scan.schema.json`](schemas/v1/scan.schema.json) |
| OCI `find` or `scan --format=json` | [`oci.schema.json`](schemas/v1/oci.schema.json) |
| Local or OCI `lint --format=json` | [`lint.schema.json`](schemas/v1/lint.schema.json) |
| `lint --list-rules --format=json` | [`lint-rules.schema.json`](schemas/v1/lint-rules.schema.json) |
| Each `--progress=json` stderr payload, without its prefix | [`progress.schema.json`](schemas/v1/progress.schema.json) |

## Lint rules

Availability does not mean a rule is enabled in every profile or has complete
evidence for every target. Run `./envscout lint --list-rules` for profile defaults,
recommendations and known limitations; add `--format json` for machine-readable
metadata. `ENV011` is a design entry and is not evaluated.

Use `./envscout lint --rule ENV014 PATH` to check whether a conda environment
records `openssl` below 3.5.0. This opt-in rule checks package versions, not
the library an application loads or the TLS key exchange it negotiates.

<!-- lint-rules:start -->
| ID | Rule | Sources | Status |
|---|---|---|---|
| `ENV001` | High conda transaction count | `dir`, `oci-archive` | Available |
| `ENV002` | No recognized project lockfile | `dir` | Available |
| `ENV003` | Python packages with no recorded conda owner | `dir` | Available |
| `ENV004` | Conflicting Python package versions in metadata | `dir` | Available |
| `ENV005` | Extra packages in the tooling environment | `dir` | Available |
| `ENV006` | Duplicate conda package sets | `dir` | Available |
| `ENV007` | Defaults and conda-forge mixed | `dir` | Available |
| `ENV008` | Host package cache content | `dir` | Available |
| `ENV009` | Python version is past upstream end-of-life | `dir` | Available |
| `ENV010` | Installed conda metadata differs from pixi.lock | `dir` | Available |
| `ENV011` | pixi.lock is stale against its manifest | `dir` | Unavailable |
| `ENV012` | Recorded conda requests lack version constraints | `dir` | Available |
| `ENV013` | CA packages below eMudhra remediation minimum | `dir`, `oci-archive` | Available |
| `ENV014` | Conda OpenSSL below 3.5.0 | `dir`, `oci-archive` | Available |
| `IMG001` | Package archives shipped in image | `oci-archive` | Available |
| `IMG002` | Extracted package cache shipped in image | `oci-archive` | Available |
| `IMG003` | Installer shipped alongside application environment | `oci-archive` | Available |
| `IMG004` | Cache hidden by later layers still ships | `oci-archive` | Available |
| `IMG005` | Package manager executables shipped in image | `oci-archive` | Available |
| `IMG006` | Shell present under shell-free image policy | `oci-archive` | Available |
<!-- lint-rules:end -->

`make test` checks this table against the registry. `make lint` also checks exported
declaration comments, alongside the standard linters.

## Releases

A maintainer pushes a new `vMAJOR.MINOR.PATCH` tag for a commit on `main`.
[Prepare release](.github/workflows/release.yml) uses the same
[build action](.github/actions/build/action.yml) as CI. Each platform job
builds its binary, generates an SPDX JSON SBOM, and signs the build provenance
and SBOM with Sigstore in that job. The workflow collects all five sets of
assets in a GitHub draft with generated notes. The SBOM does not enumerate
the Rust crates statically linked through `go-rattler`.

Publish only after the workflow succeeds. Check that immutable releases are
still enabled and that the tag resolves to the commit shown in the draft.
Confirm each platform has a binary, an SPDX SBOM, and two Sigstore bundles.
Edit the generated notes, then publish with **Set as the latest release**
selected. GitHub locks the tag and assets on publication.
Release tags should be created only by trusted maintainers and never moved.

If preparation fails, do not publish a partial draft. Review and remove any
incomplete draft before rerunning **all jobs**; release assets are never taken
from a previous run attempt, and the workflow won't replace an existing draft.

## Built with

* [fastwalk](https://github.com/charlievieth/fastwalk) for fast directory traversal
* [stereoscope](https://github.com/anchore/stereoscope) for processing container images
* [syft](https://github.com/anchore/syft) for SBOM generation
* [go-rattler](https://github.com/conda-incubator/go-rattler) for conda domain specific functions through [rattler](https://github.com/conda/rattler)
* [cobra](https://github.com/spf13/cobra) for a modern Go CLI experience

Licensed under BSD-3-Clause.
