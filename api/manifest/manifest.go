// Package manifest embeds the schema of module manifests, against which the
// core checks every manifest it is given (contracts, section 3, MAN-1).
package manifest

import "embed"

// Files holds module-manifest.schema.json, by its path in this directory.
//
//go:embed module-manifest.schema.json
var Files embed.FS
