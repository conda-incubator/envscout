package discovery

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestReportScopeBudgetAndCancellation(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, scope := WithReportScope(ctx)
	if _, err := Find(ctx, []string{root}, false); err != nil {
		t.Fatal(err)
	}
	dir, err := scope.OpenDirectory(root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	scope.remaining = 1
	if _, err := dir.StatFile("absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("one remaining probe should classify absence: %v", err)
	}
	if _, err := dir.StatFile("absent"); !errors.Is(err, errReportScope) {
		t.Fatalf("exhaustion must not be reported as absence: %v", err)
	}
	scope.remaining = 1
	cancel()
	if _, err := dir.StatFile("absent"); !errors.Is(err, errReportScope) {
		t.Fatalf("cancellation must not be reported as absence: %v", err)
	}
}

func TestReportScopeRejectsReplacedRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "original")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, scope := WithReportScope(context.Background())
	if _, err := Find(ctx, []string{root}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root, filepath.Join(parent, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if dir, err := scope.OpenDirectory(root, ""); err == nil {
		_ = dir.Close()
		t.Fatal("a new directory does not inherit a discovery root's admission")
	}
}
