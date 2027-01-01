// Package web embeds the built UI (web/dist, produced by `npm run build`).
package web

import "embed"

// Dist holds the built UI. It contains only .keep until the UI is built.
//
//go:embed all:dist
var Dist embed.FS

// NavShared is the sidebar's definition (src/lib/nav.shared.json), which the web UI imports. It is embedded as
// EasyIMS does, for a navigation manifest EasyManager can read.
//
//go:embed src/lib/nav.shared.json
var NavShared []byte
