package ccf_libs.collection_test

import data.ccf_libs.collection

test_scopes_of_all_errors if {
	inp := {"collection": {"errors": [
		{"scope": "tags", "message": "AccessDenied"},
		{"scope": "cloudtrail_events", "message": "AccessDenied"},
		{"scope": "tags", "message": "Throttling"},
	]}}
	collection.uncollected_scopes == {"tags", "cloudtrail_events"} with input as inp
}

test_no_scopes_without_errors if {
	every inp in [
		{},
		{"collection": {}},
		{"collection": {"errors": []}},
		{"collection": {"errors": null}},
	] {
		collection.uncollected_scopes == set() with input as inp
	}
}
