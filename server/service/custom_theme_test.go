package service

// CUSTOM: theme / branding. Frontend-only (accent color, favicon); this guards the hooks
// and files so a bad merge is caught.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomThemeHooksPresent(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		require.NoError(t, err, path)
		return string(b)
	}

	// Our stylesheets are loaded, and loaded last: an override only wins if it comes after
	// Fleet's own definitions.
	index := strings.TrimRight(read("frontend/index.scss"), "\n")
	lines := strings.Split(index, "\n")
	assert.True(t, strings.HasPrefix(lines[len(lines)-1], `@import "custom/**/*.scss"; // CUSTOM: core`),
		"the custom stylesheet import must be the last line of frontend/index.scss, got %q", lines[len(lines)-1])

	theme := read("frontend/custom/theme/_styles.scss")
	assert.Contains(t, theme, "--core-fleet-green: #ff5b00;")
	assert.Contains(t, theme, "body.dark-mode {")

	// Fleet must still define the accent as CSS variables with these names, or our
	// override silently stops having any effect.
	colors := read("frontend/styles/var/colors.scss")
	for _, v := range []string{"--core-fleet-green:", "--core-fleet-green-over:", "--core-fleet-green-down:", "$core-fleet-green: var(--core-fleet-green);"} {
		assert.Contains(t, colors, v, "Fleet's colors.scss no longer defines %s", v)
	}

	tmpl := read("frontend/templates/react.ejs")
	// The template requires the image, so webpack emits it; it must not live under assets/,
	// which `make generate` wipes of uncommitted files.
	assert.Contains(t, tmpl, "<!-- CUSTOM: branding -->\n    <link rel=\"icon\" type=\"image/png\" href=\"{{.URLPrefix}}<%= require('../custom/branding/favicon.png') %>\" />")
	assert.NotContains(t, tmpl, "assets/favicon.ico", "Fleet's favicon link came back")

	const favicon = "frontend/custom/branding/favicon.png"
	b, err := os.ReadFile(filepath.Join("..", "..", favicon))
	require.NoError(t, err, favicon)
	assert.True(t, bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")), "%s is not a PNG", favicon)
	// Below 8 KB webpack inlines the image as a data: URL, which the template's URL prefix would break.
	assert.Greater(t, len(b), 8*1024, "%s must stay above webpack's 8 KB inlining limit", favicon)
}
