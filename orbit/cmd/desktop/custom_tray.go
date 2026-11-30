package main

// CUSTOM: trayapp. Our tray icon instead of Fleet's. It needs no hook: Fleet's code shows
// whatever iconDark holds, and this runs before the tray starts. On macOS Fleet sets it as
// a template icon, so the menu bar draws the shape in one colour.
func init() {
	iconDark = customTrayIcon
}
