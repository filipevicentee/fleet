package menu

// CUSTOM: trayapp. Our tray menu: no "My device", no "About Fleet", and an "App catalog"
// entry where "My device" used to be. Fleet's NewManager still builds the menu; this factory
// sits between it and the tray and decides which of its items really get added, so the
// rest of Fleet's menu code keeps working on items that simply never appear.

// CustomAppCatalogTitle is a placeholder for now: clicking it does nothing.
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
		c.Factory.AddMenuItem(CustomAppCatalogTitle, "")
		return customAbsentItem{}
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

// customAbsentItem stands in for an item that is not in the tray: every change is ignored
// and it is never clicked (a nil channel never delivers).
type customAbsentItem struct{}

func (customAbsentItem) SetTitle(string)            {}
func (customAbsentItem) Enable()                    {}
func (customAbsentItem) Disable()                   {}
func (customAbsentItem) Show()                      {}
func (customAbsentItem) Hide()                      {}
func (customAbsentItem) ClickedCh() <-chan struct{} { return nil }
