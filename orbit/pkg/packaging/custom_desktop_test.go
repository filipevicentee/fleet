package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func customWrite(t *testing.T, path string, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o755))
}

func TestCustomReplaceDesktopWindows(t *testing.T) {
	root := t.TempDir()
	stock := filepath.Join(root, "bin", "desktop", "windows", "stable", "fleet-desktop.exe")
	customWrite(t, stock, "fleet's")
	ours := filepath.Join(t.TempDir(), "fleet-desktop.exe")
	customWrite(t, ours, "ours")

	data := &UpdatesData{DesktopPath: stock}
	opt := Options{Desktop: true, DisableUpdates: true}

	// Every refusal must leave Fleet's file alone.
	for name, tc := range map[string]struct {
		opt Options
		src string
		msg string
	}{
		"updates on":     {Options{Desktop: true}, ours, "--disable-updates"},
		"no tray app":    {Options{DisableUpdates: true}, ours, "--fleet-desktop"},
		"missing file":   {opt, filepath.Join(root, "nope.exe"), "no such file"},
		"a folder":       {opt, root, "is not a file"},
		"wrong platform": {opt, filepath.Join(root, "desktop.app.tar.gz"), "fleet-desktop.exe"},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "wrong platform" {
				customWrite(t, tc.src, "mac build")
			}
			err := customReplaceDesktop(tc.opt, data, tc.src)
			require.ErrorContains(t, err, tc.msg)
			got, err := os.ReadFile(stock)
			require.NoError(t, err)
			assert.Equal(t, "fleet's", string(got))
		})
	}

	require.NoError(t, customReplaceDesktop(opt, data, ours))
	got, err := os.ReadFile(stock)
	require.NoError(t, err)
	assert.Equal(t, "ours", string(got))
}

func TestCustomReplaceDesktopMacOS(t *testing.T) {
	root := t.TempDir()
	stableDir := filepath.Join(root, "bin", "desktop", "macos", "stable")
	exec := filepath.Join(stableDir, "Fleet Desktop.app", "Contents", "MacOS", "fleet-desktop")
	customWrite(t, exec, "fleet's")
	leftover := filepath.Join(stableDir, "Fleet Desktop.app", "Contents", "Resources", "fleet.icns")
	customWrite(t, leftover, "fleet's icon")

	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for _, dir := range []string{"Fleet Desktop.app/", "Fleet Desktop.app/Contents/", "Fleet Desktop.app/Contents/MacOS/"} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}))
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "Fleet Desktop.app/Contents/MacOS/fleet-desktop", Typeflag: tar.TypeReg, Mode: 0o755, Size: 4,
	}))
	_, err := tw.Write([]byte("ours"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	ours := filepath.Join(t.TempDir(), "desktop.app.tar.gz")
	require.NoError(t, os.WriteFile(ours, archive.Bytes(), 0o644))

	data := &UpdatesData{DesktopPath: exec}
	opt := Options{Desktop: true, DisableUpdates: true}

	notArchive := filepath.Join(t.TempDir(), "fleet-desktop.exe")
	customWrite(t, notArchive, "windows build")
	require.ErrorContains(t, customReplaceDesktop(opt, data, notArchive), "desktop.app.tar.gz")

	require.NoError(t, customReplaceDesktop(opt, data, ours))
	got, err := os.ReadFile(exec)
	require.NoError(t, err)
	assert.Equal(t, "ours", string(got))
	info, err := os.Stat(exec)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&0o100, "must stay executable")
	// The whole bundle is replaced, nothing of Fleet's is left inside it.
	assert.NoFileExists(t, leftover)
}

// A merge that drops a hook must fail here: without it the installer silently ships
// Fleet's tray app again.
func TestCustomTrayAppPackagingHooksPresent(t *testing.T) {
	for _, name := range []string{"windows.go", "macos.go"} {
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.Contains(t, string(src),
			"updatesData, err := customInitializeUpdates(opt, updateOpt) // CUSTOM: trayapp", name)
	}
}
