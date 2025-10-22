package parser

import (
	"archive/zip"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReadFileSuccessCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		create func(t *testing.T, dir string) (string, []byte)
	}{
		{
			name: "xml",
			create: func(t *testing.T, dir string) (string, []byte) {
				path := filepath.Join(dir, "sample.xml")
				payload := []byte("<root>value</root>")
				assert.NoError(t, os.WriteFile(path, payload, 0o600))
				return path, payload
			},
		},
		{
			name: "uppercase xml",
			create: func(t *testing.T, dir string) (string, []byte) {
				path := filepath.Join(dir, "sample.XML")
				payload := []byte("<root>upper</root>")
				assert.NoError(t, os.WriteFile(path, payload, 0o600))
				return path, payload
			},
		},
		{
			name: "gzip xml",
			create: func(t *testing.T, dir string) (string, []byte) {
				path := filepath.Join(dir, "sample.xml.gz")
				payload := []byte("<root>gzip</root>")
				f, err := os.Create(path)
				assert.NoError(t, err)
				gz := gzip.NewWriter(f)
				_, err = gz.Write(payload)
				assert.NoError(t, err)
				assert.NoError(t, gz.Close())
				assert.NoError(t, f.Close())
				return path, payload
			},
		},
		{
			name: "zip xml",
			create: func(t *testing.T, dir string) (string, []byte) {
				path := filepath.Join(dir, "sample.zip")
				payload := []byte("<root>zip</root>")
				f, err := os.Create(path)
				assert.NoError(t, err)
				zw := zip.NewWriter(f)
				w, err := zw.Create("inner/report.xml")
				assert.NoError(t, err)
				_, err = w.Write(payload)
				assert.NoError(t, err)
				assert.NoError(t, zw.Close())
				assert.NoError(t, f.Close())
				return path, payload
			},
		},
	}

	for _, tt := range tests {
		tc := tt
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path, want := tc.create(t, dir)
			got, err := ReadFile(path)
			if !assert.NoError(t, err) {
				return
			}
			assert.Equal(t, want, got)
		})
	}
}

func TestReadFileErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		prepare     func(t *testing.T, dir string) string
		expectError string
	}{
		{
			name: "zip without xml",
			prepare: func(t *testing.T, dir string) string {
				path := filepath.Join(dir, "sample.zip")
				f, err := os.Create(path)
				assert.NoError(t, err)
				zw := zip.NewWriter(f)
				w, err := zw.Create("inner/readme.txt")
				assert.NoError(t, err)
				_, err = io.WriteString(w, "text")
				assert.NoError(t, err)
				assert.NoError(t, zw.Close())
				assert.NoError(t, f.Close())
				return path
			},
			expectError: "no XML file",
		},
		{
			name: "unsupported extension",
			prepare: func(t *testing.T, dir string) string {
				path := filepath.Join(dir, "sample.txt")
				assert.NoError(t, os.WriteFile(path, []byte("text"), 0o600))
				return path
			},
			expectError: "unsupported file type",
		},
		{
			name: "gzip missing file",
			prepare: func(_ *testing.T, dir string) string {
				// non-existent path to trigger os.Open error in readGzip
				return filepath.Join(dir, "missing.gz")
			},
			expectError: "no such file",
		},
		{
			name: "gzip invalid header",
			prepare: func(t *testing.T, dir string) string {
				path := filepath.Join(dir, "bad.gz")
				// invalid gzip content triggers gzip.NewReader error
				_ = os.WriteFile(path, []byte("not a gzip stream"), 0o600)
				return path
			},
			expectError: "invalid header",
		},
		{
			name: "zip invalid file",
			prepare: func(t *testing.T, dir string) string {
				path := filepath.Join(dir, "bad.zip")
				// garbage zip triggers zip.OpenReader error
				_ = os.WriteFile(path, []byte("not a zip"), 0o600)
				return path
			},
			expectError: "zip",
		},
	}

	for _, tt := range tests {
		tc := tt
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := tc.prepare(t, dir)
			_, err := ReadFile(path)
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), tc.expectError)
			}
		})
	}
}

// func TestReadFile_InternalErrors(t *testing.T) {
// 	t.Parallel()
// 	dir := t.TempDir()

// 	t.Run("gzip invalid header", func(t *testing.T) {
// 		path := filepath.Join(dir, "broken.gz")
// 		// Write garbage instead of valid gzip
// 		assert.NoError(t, os.WriteFile(path, []byte("not a gzip stream"), 0o600))
// 		_, err := ReadFile(path)
// 		assert.Error(t, err)
// 		assert.Contains(t, err.Error(), "invalid header")
// 	})

// 	t.Run("gzip copy error", func(t *testing.T) {
// 		// Create a valid gzip file truncated midstream to trigger io.Copy failure
// 		path := filepath.Join(dir, "truncated.gz")
// 		f, err := os.Create(path)
// 		require.NoError(t, err)
// 		gz := gzip.NewWriter(f)
// 		_, _ = gz.Write([]byte("<root>incomplete"))
// 		_ = f.Close() // leave gzip writer open without closing = corrupt
// 		_, err = ReadFile(path)
// 		assert.Error(t, err)
// 	})

// 	t.Run("zip invalid file", func(t *testing.T) {
// 		path := filepath.Join(dir, "broken.zip")
// 		assert.NoError(t, os.WriteFile(path, []byte("notzip"), 0o600))
// 		_, err := ReadFile(path)
// 		assert.Error(t, err)
// 		assert.Contains(t, err.Error(), "not a valid zip file")
// 	})

// 	t.Run("zip inner file open failure", func(t *testing.T) {
// 		path := filepath.Join(dir, "badinner.zip")
// 		f, err := os.Create(path)
// 		require.NoError(t, err)
// 		zw := zip.NewWriter(f)
// 		// create entry but don't write full content so io.Copy will fail
// 		w, err := zw.Create("report.xml")
// 		require.NoError(t, err)
// 		_, _ = w.Write([]byte("<root>broken"))
// 		require.NoError(t, zw.Close())
// 		require.NoError(t, f.Close())

// 		// Corrupt the zip by truncating its end to trigger io.Copy read error
// 		info, _ := os.Stat(path)
// 		assert.NoError(t, os.Truncate(path, info.Size()-5))
// 		_, err = ReadFile(path)
// 		assert.Error(t, err)
// 	})
// }
