package menu

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customSeparator = "---"

// customTray records what reaches the real tray, in order, and keeps the items so their
// later state can be read.
type customTray struct {
	entries []string
	items   []*MockMenuItem
}

func (t *customTray) AddMenuItem(title string, _ string) Item {
	item := NewMockMenuItem(title)
	t.entries = append(t.entries, title)
	t.items = append(t.items, item)
	return item
}

func (t *customTray) AddSeparator() {
	t.entries = append(t.entries, customSeparator)
}

func (t *customTray) visible() []string {
	var titles []string
	for _, item := range t.items {
		if item.Visible {
			titles = append(titles, item.Title)
		}
	}
	return titles
}

func TestCustomMenu(t *testing.T) {
	tray := &customTray{}
	m := NewManager("1.2.3", NewCustomFactory(tray))

	// Built by Fleet's own NewManager, so a renamed or reordered item upstream shows up here.
	require.Equal(t, []string{
		"Fleet Desktop v1.2.3",
		customSeparator,
		"Migrate to Fleet",
		CustomAppCatalogTitle,
		"🛜🚫 Your computer is not connected to Fleet.",
		"Self service",
	}, tray.entries)

	assert.Equal(t, customAbsentItem{}, m.Items.MyDevice)
	assert.Equal(t, customAbsentItem{}, m.Items.Transparency)
	assert.Nil(t, m.Items.MyDevice.ClickedCh())
	assert.Nil(t, m.Items.Transparency.ClickedCh())

	usual := []string{"Fleet Desktop v1.2.3", CustomAppCatalogTitle}
	offline := append(append([]string{}, usual...), "🛜🚫 Your computer is not connected to Fleet.")

	// Whatever state Fleet's code moves the menu into, the removed items never come back.
	m.SetConnecting()
	assert.Equal(t, usual, tray.visible())

	m.SetConnected(&fleet.DesktopSummary{}, true)
	assert.Equal(t, usual, tray.visible())

	failing := uint(3)
	m.UpdateFailingPolicies(&failing)
	assert.Equal(t, usual, tray.visible())

	m.SetOffline()
	assert.Equal(t, offline, tray.visible())

	m.SetConnected(&fleet.DesktopSummary{}, true)
	assert.Equal(t, usual, tray.visible())

	var appCatalog *MockMenuItem
	for _, item := range tray.items {
		if item.Title == CustomAppCatalogTitle {
			appCatalog = item
		}
	}
	require.NotNil(t, appCatalog)
	assert.True(t, appCatalog.Enabled)
}

// A merge that drops a hook or an icon file must fail here, not on a device.
func TestCustomTrayAppHooksPresent(t *testing.T) {
	desktopDir := filepath.Join("..")

	main, err := os.ReadFile(filepath.Join(desktopDir, "desktop.go"))
	require.NoError(t, err)
	assert.Contains(t, string(main),
		"menu.NewManager(version, menu.NewCustomFactory(menu.NewSystrayFactory())) // CUSTOM: trayapp")
	// custom_tray.go swaps the icon by assigning this variable, so Fleet must still read it.
	assert.Contains(t, string(main), "systray.SetTemplateIcon(iconDark, iconDark)")

	swap, err := os.ReadFile(filepath.Join(desktopDir, "custom_tray.go"))
	require.NoError(t, err)
	assert.Contains(t, string(swap), "iconDark = customTrayIcon")

	for _, icon := range []string{"custom_tray.ico", "custom_tray.png"} {
		info, err := os.Stat(filepath.Join(desktopDir, icon))
		require.NoError(t, err, icon)
		assert.Positive(t, info.Size(), icon)
	}
}
