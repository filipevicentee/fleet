package packaging

// CUSTOM: trayapp. Puts our own tray app into the installer in place of the one fleetctl
// downloads from Fleet. Switched on by pointing CUSTOM_FLEET_DESKTOP at our build when
// running `fleetctl package`; without it the installer is Fleet's stock one.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fleetdm/fleet/v4/orbit/pkg/update"
	"github.com/fleetdm/fleet/v4/pkg/file"
	"github.com/rs/zerolog/log"
)

const (
	customDesktopEnv = "CUSTOM_FLEET_DESKTOP"
	// Fleet's own app bundle is about 30 MB unpacked.
	customDesktopMaxFileSize = 500 * 1024 * 1024
)

// customInitializeUpdates is InitializeUpdates plus the swap.
func customInitializeUpdates(opt Options, updateOpt update.Options) (*UpdatesData, error) {
	data, err := InitializeUpdates(updateOpt)
	if err != nil {
		return nil, err
	}
	src := os.Getenv(customDesktopEnv)
	if src == "" {
		return data, nil
	}
	if err := customReplaceDesktop(opt, data, src); err != nil {
		return nil, fmt.Errorf("%s: %w", customDesktopEnv, err)
	}
	log.Info().Str("path", src).Msg("packaged our own tray app instead of Fleet's")
	return data, nil
}

func customReplaceDesktop(opt Options, data *UpdatesData, src string) error {
	if !opt.Desktop || data.DesktopPath == "" {
		return errors.New("needs --fleet-desktop")
	}
	// With updates on, the agent compares the tray app with Fleet's update server and
	// downloads Fleet's own again, so the installer would only look right for a few minutes.
	if !opt.DisableUpdates {
		return errors.New("needs --disable-updates, otherwise the agent replaces the tray app with Fleet's own")
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", src)
	}

	if strings.HasSuffix(data.DesktopPath, ".exe") {
		if !strings.HasSuffix(strings.ToLower(src), ".exe") {
			return errors.New("a Windows installer needs the fleet-desktop.exe built by `make desktop-windows`")
		}
		return file.Copy(src, data.DesktopPath, 0o755)
	}

	// macOS: the tray app is a bundle, "Fleet Desktop.app/Contents/MacOS/fleet-desktop".
	if !strings.HasSuffix(src, ".tar.gz") {
		return errors.New("a macOS installer needs the desktop.app.tar.gz built by `make desktop-app-tar-gz`")
	}
	appDir := filepath.Dir(filepath.Dir(filepath.Dir(data.DesktopPath)))
	if !strings.HasSuffix(appDir, ".app") {
		return fmt.Errorf("unexpected tray app location %s", data.DesktopPath)
	}
	if err := os.RemoveAll(appDir); err != nil {
		return err
	}
	if err := file.ExtractTarGz(src, filepath.Dir(appDir), customDesktopMaxFileSize, log.Logger); err != nil {
		return err
	}
	if _, err := os.Stat(data.DesktopPath); err != nil {
		return fmt.Errorf("the archive does not contain %s: %w", filepath.Base(appDir), err)
	}
	return nil
}
