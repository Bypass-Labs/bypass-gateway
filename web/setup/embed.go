// Package websetup embeds the AI-guided setup UI static files.
package websetup

import "embed"

// FS contains the embedded setup static files (index.html, setup.js, setup.css).
//
//go:embed index.html setup.js setup.css
var FS embed.FS
