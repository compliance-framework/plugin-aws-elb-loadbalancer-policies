package compliance_framework.collection_errors_test

# Each policy has its own copy of uncollected_scopes; these tests run the same cases against all of them.
copies := {
	"elbv2_ownership_tags": data.compliance_framework.elbv2_ownership_tags.uncollected_scopes,
	"elbv2_edge_endpoint_inventory": data.compliance_framework.elbv2_edge_endpoint_inventory.uncollected_scopes,
	"elbv2_management_change_audit_events": data.compliance_framework.elbv2_management_change_audit_events.uncollected_scopes,
	"elbv2_asset_disposal": data.compliance_framework.elbv2_asset_disposal.uncollected_scopes,
}

test_scopes_of_all_errors if {
	inp := {"collection": {"errors": [
		{"scope": "tags", "message": "AccessDenied"},
		{"scope": "cloudtrail_events", "message": "AccessDenied"},
		{"scope": "tags", "message": "Throttling"},
	]}}
	result := copies with input as inp
	count(result) == 4
	every scopes in result {
		scopes == {"tags", "cloudtrail_events"}
	}
}

test_no_scopes_without_errors if {
	every inp in [
		{},
		{"collection": null},
		{"collection": {}},
		{"collection": {"errors": null}},
		{"collection": {"errors": []}},
	] {
		result := copies with input as inp
		count(result) == 4
		every scopes in result {
			scopes == set()
		}
	}
}
