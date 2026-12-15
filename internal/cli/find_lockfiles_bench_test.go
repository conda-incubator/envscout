package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conda-incubator/envscout/internal/discovery"
	"github.com/conda-incubator/envscout/internal/inventory"
)

// Compare full CLI runs, including discovery, Python metadata and JSON encoding.
// Filesystem metadata is warm; association caches are new on every command.
func BenchmarkFindLockfilesJSON(b *testing.B) {
	for _, name := range []string{"known-project", "known-shared-workspace", "roots-sparse-locks", "roots-no-locks"} {
		b.Run(name, func(b *testing.B) {
			root := findDetectorRoot(b)
			roots := []string{root}
			if strings.HasPrefix(name, "known-") {
				useFindFixtureHome(b, root)
				roots = nil
			}
			buildFindLockBenchmark(b, root, name)
			ctx, scope := discovery.WithReportScope(context.Background())
			report, err := findLocal(ctx, roots)
			if err != nil || len(report.Environments) == 0 {
				b.Fatalf("fixture discovery: %d environments, %v", len(report.Environments), err)
			}
			_, read := inventory.LocalLockfiles(ctx, scope, report.Environments)
			for _, enabled := range []bool{false, true} {
				args := []string{"find", "--format=json"}
				mode := "baseline"
				if enabled {
					args = append(args, "--lockfiles")
					mode = "lockfiles"
				}
				args = append(args, roots...)
				b.Run(mode, func(b *testing.B) {
					b.ReportAllocs()
					for range b.N {
						cmd := New()
						cmd.SetArgs(args)
						cmd.SetOut(io.Discard)
						cmd.SetErr(io.Discard)
						if err := cmd.Execute(); err != nil {
							b.Fatal(err)
						}
					}
					if enabled {
						b.ReportMetric(float64(scope.ProbesUsed()), "probes/op")
						b.ReportMetric(float64(read), "metadata-B/op")
					}
				})
			}
		})
	}
}

func buildFindLockBenchmark(b *testing.B, root, name string) {
	b.Helper()
	project := func(dir string, locked bool) {
		writeFindDetectorFile(b, dir, ".venv/pyvenv.cfg", "include-system-site-packages = false\n")
		writeFindDetectorFile(b, dir, "pyproject.toml", "[project]\nname = 'benchmark'\n")
		if locked {
			writeFindDetectorFile(b, dir, "uv.lock", findDetectorLockContents)
		}
	}
	switch name {
	case "known-project":
		project(root, true)
	case "known-shared-workspace":
		var manifest strings.Builder
		manifest.WriteString(findDetectorWorkspace + "[environments]\n")
		for i := range 64 {
			env := fmt.Sprintf("env%03d", i)
			fmt.Fprintf(&manifest, "%s = []\n", env)
			writeFindDetectorFile(b, root, filepath.Join(".conda", "envs", env, "conda-meta", "pkg.json"), "{}")
		}
		writeFindDetectorFile(b, root, "conda.toml", manifest.String())
		writeFindDetectorFile(b, root, "conda.lock", findDetectorLockContents)
	case "roots-sparse-locks":
		for i := range 64 {
			project(filepath.Join(root, fmt.Sprintf("project%03d", i)), i%8 == 0)
		}
	case "roots-no-locks":
		project(root, false)
		for i := range 512 {
			writeFindDetectorFile(b, root, fmt.Sprintf("unrelated/d%03d/file", i), "ignored")
		}
	}
}
