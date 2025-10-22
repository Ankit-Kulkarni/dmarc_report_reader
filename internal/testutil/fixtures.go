package testutil

import (
	"path/filepath"
	"runtime"
)

// FixturePath returns an absolute path to a file in the project's /testdata directory.
// It works no matter which subpackage the test runs from.
func FixturePath(parts ...string) string {
	_, file, _, _ := runtime.Caller(0)
	// Move up from internal/testutil to project root, then into testdata/
	base := filepath.Join(filepath.Dir(file), "..", "..", "testdata")
	return filepath.Join(append([]string{base}, parts...)...)
}
