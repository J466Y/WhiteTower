package inventory

// OccupySearches lets the caller into the inventory's gate of searches, as a
// search of theirs that runs would, and returns the function that lets them
// out.
func OccupySearches(inv *Inventory, caller string) (func(), error) {
	return inv.searches.enter(caller)
}
