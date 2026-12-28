package ccf_libs.collection

# What the plugin could not read for this record; the fields that depend on it are empty or incomplete.
uncollected_scopes := {scope |
	some collection_error in object.get(input, ["collection", "errors"], [])
	scope := object.get(collection_error, "scope", "")
}
