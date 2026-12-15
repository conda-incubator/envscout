package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBase = "https://raw.githubusercontent.com/conda-incubator/envscout/main/schemas/v1/"

func loadJSONContracts(t *testing.T) *jsonschema.Compiler {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{}) // Resolve only registered resources and built-in metaschemas.
	compiler.AssertFormat()
	paths, err := filepath.Glob(filepath.Join("..", "..", "schemas", "v1", "*.schema.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("locate JSON Schema bundle: %d files, %v", len(paths), err)
	}
	for _, path := range paths {
		file := filepath.Base(path)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("decode %s: %v", file, err)
		}
		obj, ok := doc.(map[string]any)
		if !ok || obj["$id"] != schemaBase+file || obj["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Fatalf("%s must declare its canonical ID and the Draft 2020-12 dialect", file)
		}
		if err := compiler.AddResource(schemaBase+file, obj); err != nil {
			t.Fatal(err)
		}
	}
	return compiler
}

func jsonContract(t *testing.T, compiler *jsonschema.Compiler, name string) *jsonschema.Schema {
	t.Helper()
	schema, err := compiler.Compile(schemaBase + name + ".schema.json")
	if err != nil {
		t.Fatalf("compile %s schema: %v", name, err)
	}
	return schema
}

func assertJSONContract(t *testing.T, schema *jsonschema.Schema, payload string) {
	t.Helper()
	if err := schema.Validate(decodeContractJSON(t, payload)); err != nil {
		t.Fatalf("output violates its JSON Schema: %v", err)
	}
}

func decodeContractJSON(t *testing.T, payload string) any {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("decode JSON output: %v", err)
	}
	return doc
}

func TestJSONContractsRejectInvalidValues(t *testing.T) {
	contracts := loadJSONContracts(t)
	find := jsonContract(t, contracts, "find")
	progress := jsonContract(t, contracts, "progress")
	findRow := func(fields string) string {
		return `{"mode":"roots","roots":["/app"],"hints":[],"issues":[],"environments":[{` +
			`"name":"demo","kind":"venv","path":"/app/.venv"` + fields + `}]}`
	}
	for _, tc := range []struct {
		name, payload string
		schema        *jsonschema.Schema
	}{
		{"missing revision", findRow(""), find},
		{"venv conda revision", findRow(`,"revision":1`), find},
		{"association missing path and basis", findRow(`,"revision":null,"has_associated_lockfile":true`), find},
		{"unassociated row with path", findRow(`,"revision":null,"has_associated_lockfile":false,"lockfile_path":"/app/uv.lock"`), find},
		{"lock path without association", findRow(`,"revision":null,"lockfile_path":"/app/uv.lock","lockfile_basis":"layout"`), find},
		{"ambiguity with only one candidate", findRow(`,"revision":null,"has_associated_lockfile":null,"lockfile_candidates":[{"path":"/app/uv.lock","basis":"layout"}]`), find},
		{"progress unknown version", `{"v":2,"phase":"discovery","completed":null,"total":null}`, progress},
		{"progress inconsistent counts", `{"v":1,"phase":"sbom","completed":0,"total":null}`, progress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.schema.Validate(decodeContractJSON(t, tc.payload)); err == nil {
				t.Fatalf("schema accepted invalid output: %s", tc.payload)
			}
		})
	}
}

func TestJSONContractAllowsAdditiveProperties(t *testing.T) {
	contract := jsonContract(t, loadJSONContracts(t), "find")
	assertJSONContract(t, contract, `{
		"mode":"roots","roots":["/app"],"hints":[],"issues":[],
		"environments":[{"name":"demo","kind":"venv","path":"/app/.venv","revision":null,"future_row_field":true}],
		"future_report_field":{}}
	`)
}

func TestScanJSONContractRejectsFindOnlyFields(t *testing.T) {
	contract := jsonContract(t, loadJSONContracts(t), "scan")
	doc := decodeContractJSON(t, `{
		"source":"dir","started_at":"2026-01-01T00:00:00Z","status":"incomplete","error":"context canceled",
		"discovery":{"mode":"roots","roots":["/app"],"hints":[],"issues":[],
			"environments":[{"name":"demo","kind":"venv","path":"/app/.venv","revision":null}]},
		"observations":[],"discovery_duration_ns":0,"total_duration_ns":0
	}`).(map[string]any)
	if err := contract.Validate(doc); err != nil {
		t.Fatalf("invalid baseline scan fixture: %v", err)
	}
	row := doc["discovery"].(map[string]any)["environments"].([]any)[0].(map[string]any)
	row["has_associated_lockfile"] = nil
	if err := contract.Validate(doc); err == nil {
		t.Fatal("scan schema accepted find-only association data")
	}
}
