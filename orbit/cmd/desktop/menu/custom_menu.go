package menu

// CUSTOM: trayapp. Our tray menu: no "My device", no "About Fleet", and an "App catalog"
// entry where "My device" used to be. Fleet's NewManager still builds the menu; this factory
// sits between it and the tray and decides which of its items really get added, so the
// rest of Fleet's menu code keeps working on items that simply never appear.

import "strings"

// CustomAppCatalogTitle is the entry that opens the device's App catalog page (served by
// our Fleet server at /device/<token>/apps, signed in by the device's token).
const CustomAppCatalogTitle = "App catalog"

// The titles NewManager gives the items we take out. A test fails if Fleet renames them.
const (
	customMyDeviceTitle     = "My device"
	customTransparencyTitle = "About Fleet"
)

type customFactory struct {
	Factory
	separators int
}

// NewCustomFactory wraps the factory that adds items to the real tray.
func NewCustomFactory(factory Factory) Factory {
	return &customFactory{Factory: factory}
}

func (c *customFactory) AddMenuItem(title string, tooltip string) Item {
	switch title {
	case customMyDeviceTitle:
		// It takes "My device"'s place in Fleet's own code too: Fleet switches it on once
		// the device's token works, and opens a page when it is clicked (desktop.go; the
		// address is turned into the App catalog's by CustomAppCatalogURL).
		return customAppCatalogItem{c.Factory.AddMenuItem(CustomAppCatalogTitle, "")}
	case customTransparencyTitle:
		return customAbsentItem{}
	}
	return c.Factory.AddMenuItem(title, tooltip)
}

// AddSeparator keeps the line under the version only. Fleet's second line set "About Fleet"
// apart and would be left dangling at the end of the menu.
func (c *customFactory) AddSeparator() {
	c.separators++
	if c.separators == 1 {
		c.Factory.AddSeparator()
	}
}

// customAppCatalogItem is the "App catalog" entry in the role of Fleet's "My device":
// it keeps its own name whatever Fleet calls it ("My device (2 issues)"), stays in the
// menu when Fleet hides "My device" (no connection), and is greyed out then instead.
type customAppCatalogItem struct{ item Item }

func (customAppCatalogItem) SetTitle(string)              {}
func (c customAppCatalogItem) Enable()                    { c.item.Enable() }
func (c customAppCatalogItem) Disable()                   { c.item.Disable() }
func (customAppCatalogItem) Show()                        {}
func (c customAppCatalogItem) Hide()                      { c.item.Disable() }
func (c customAppCatalogItem) ClickedCh() <-chan struct{} { return c.item.ClickedCh() }

// CustomAppCatalogURL turns the address Fleet's code opens for "My device"
// (<server>/device/<token>/policies) into the App catalog's (<server>/device/<token>/apps).
// An address of any other form is returned as it is.
func CustomAppCatalogURL(myDeviceURL string) string {
	const from, to = "/policies", "/apps"
	if !strings.HasSuffix(myDeviceURL, from) || !strings.Contains(myDeviceURL, "/device/") {
		return myDeviceURL
	}
	return strings.TrimSuffix(myDeviceURL, from) + to
}

// customAbsentItem stands in for an item that is not in the tray: every change is ignored
// and it is never clicked (a nil channel never delivers).
type customAbsentItem struct{}

func (customAbsentItem) SetTitle(string)            {}
func (customAbsentItem) Enable()                    {}
func (customAbsentItem) Disable()                   {}
func (customAbsentItem) Show()                      {}
func (customAbsentItem) Hide()                      {}
func (customAbsentItem) ClickedCh() <-chan struct{} { return nil }
