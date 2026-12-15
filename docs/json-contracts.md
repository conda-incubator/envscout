# Consuming JSON output

Use the [schema index](../README.md#json-contracts) to choose a schema by command and source. Pin the whole bundle to the binary's tag or commit. Register the files by `$id`, including shared definitions, so references resolve offline rather than fetching files from `main`. Enable `date-time` format checks if your validator treats formats as annotations. The `v1` directory versions the bundle, not the report's `schema_version` or progress `v`. Consumers should tolerate additional properties; breaking wire changes require a new contract version.

For example, a Python consumer using `jsonschema` can validate local `find` stdout from stdin:

```python
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

schemas = {p.name: json.loads(p.read_text(encoding="utf-8"))
           for p in Path("schemas/v1").glob("*.schema.json")}
registry = Registry().with_resources(
    (doc["$id"], Resource.from_contents(doc)) for doc in schemas.values()
)
validator = Draft202012Validator(schemas["find.schema.json"], registry=registry)
validator.validate(json.load(sys.stdin))
```

Distinguish omitted fields from explicit `null`. A valid report can contain findings, errors, or partial results. Handle the process exit status separately, and allow empty stdout if a command fails before producing a report. `make test` validates actual stdout and progress payloads without network access for schema resolution. When changing the wire format, update the relevant schema and output tests together.

## Progress

Read stdout and stderr while the process runs. Parse only stderr lines starting with `ENVSCOUT_PROGRESS` followed by a space. Strip that prefix, including the space, and validate the payload against the [progress schema](../schemas/v1/progress.schema.json). Other stderr lines are diagnostics.

Display indeterminate progress when the counts are `null`. Known counts start at zero and track finished attempts, including failures and pre-existing SBOMs; a whole-image attempt counts as one. Commands emit only the phases they enter, and help and rule listing emit none. Reaching the phase total does not signal success or completion: wait for the process to exit and handle the final report separately.
