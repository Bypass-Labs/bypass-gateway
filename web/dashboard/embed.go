// Package webdashboard embeds the compliance dashboard static files.
package webdashboard

import "embed"

// FS contains the embedded dashboard static files (index.html, dashboard.js, etc).
//
//go:embed index.html dashboard.js dashboard.css charts.js
var FS embed.FS
