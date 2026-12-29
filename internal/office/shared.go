package office

// Shared returns the lists that the Worker for Cloudflare uses too.
func Shared() any {
	return map[string]any{"names": givenNames, "letters": letters, "countries": countries, "states": states, "paid": paid, "goods": goods, "topics": topics, "staff": staff}
}
