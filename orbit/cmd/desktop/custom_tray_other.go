//go:build !windows

package main

import _ "embed"

// CUSTOM: trayapp. Made from custom/fleetd/tray-icon.png by custom/fleetd/make_tray_icons.go.
//
//go:embed custom_tray.png
var customTrayIcon []byte
