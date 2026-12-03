package inventory

import "time"

// OccupySearches lets the caller into the inventory's gate of searches, as a
// search of theirs that runs would, and returns the function that lets them
// out.
func OccupySearches(inv *Inventory, caller string) (func(), error) {
	return inv.searches.enter(caller)
}

// ImportLock is the key of the imports' advisory lock, which a test holds as
// an import under way would.
const ImportLock = importLock

// ShortenImports bounds the inventory's imports by d instead of
// importDeadline.
func ShortenImports(inv *Inventory, d time.Duration) { inv.importDeadline = d }

// OccupyImports lets the caller into the inventory's gate of imports, as an
// import of theirs that runs would, and returns the function that lets them
// out.
func OccupyImports(inv *Inventory, caller string) (func(), error) {
	return inv.imports.enter(caller)
}
