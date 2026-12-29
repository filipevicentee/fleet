package service

// CUSTOM: core. Fleet's own web interface is left exactly as Fleet ships it: our screens are
// in fleet-console, a project of its own. That way an update of Fleet never conflicts there.

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomFrontendIsFleetsOwn(t *testing.T) {
	root := filepath.Join("..", "..", "frontend")
	assert.NoDirExists(t, filepath.Join(root, "custom"))

	files := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		assert.False(t, bytes.Contains(b, []byte("CUSTOM:")), "%s has a change of ours in it", path)
		return nil
	}))
	assert.Greater(t, files, 1000)
}
