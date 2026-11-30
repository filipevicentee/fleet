package service

// CUSTOM: addhosts. The Add hosts dialog shows our installer command (frontend only);
// this guards the hooks in Fleet's dialog so a bad merge is caught.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomAddHostsHooksPresent(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "frontend/components/AddHostsModal/PlatformWrapper/PlatformWrapper.tsx"))
	require.NoError(t, err)
	// The formatter spreads the calls over several lines; compare without the layout.
	src := regexp.MustCompile(`\s+`).ReplaceAllString(string(b), " ")
	for _, hook := range []string{
		`// CUSTOM: addhosts import { customInstallerCommand, customInstallerHelp } from "custom/AddHosts";`,
		`value={customInstallerCommand( packageType, renderInstallerString(packageType) )} // CUSTOM: addhosts`,
		`helpText={customInstallerHelp( packageType, renderInstallerString(packageType), packageTypeHelpText )} // CUSTOM: addhosts`,
	} {
		assert.True(t, strings.Contains(src, hook), "hook missing: %s", hook)
	}
}
