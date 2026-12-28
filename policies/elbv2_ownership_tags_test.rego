package compliance_framework.elbv2_ownership_tags_test

test_owner_tag_ok if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "tags": {"owner": "platform"}}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
}

test_team_tag_ok if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "tags": {"team": "edge"}}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
}

test_empty_owner_tag_violation if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "tags": {"owner": "  "}}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 1 with input as inp
}

test_non_default_owner_key if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "tags": {"service-owner": "platform"}}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp with data.required_owner_tag_keys as ["service-owner"] # regal ignore:unresolved-reference
}

test_non_loadbalancer_record_skipped if {
	inp := {"resource": {"type": "listener", "id": "l-1"}}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
	data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
}

# A load balancer record as the plugin sends it when tags could not be read: empty tags and the reason.
untagged_with_errors(errors) := {
	"resource": {"type": "loadbalancer", "id": "lb-1"},
	"tags": {},
	"collection": {"errors": errors},
}

test_tags_not_collected_skipped if {
	inp := untagged_with_errors([{"scope": "tags", "message": "AccessDenied"}])
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
	contains(reason, "Tags of load balancer lb-1 could not be read")
}

test_tags_and_cloudtrail_events_not_collected_skipped if {
	inp := untagged_with_errors([
		{"scope": "cloudtrail_events", "message": "AccessDenied"},
		{"scope": "tags", "message": "AccessDenied"},
	])
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
	contains(reason, "Tags of load balancer lb-1 could not be read")
}

test_unrelated_collection_errors_keep_violation if {
	inp := untagged_with_errors([
		{"scope": "cloudtrail_events", "message": "AccessDenied"},
		{"scope": "describe_listeners", "message": "AccessDenied"},
	])
	object.keys(data.compliance_framework.elbv2_ownership_tags.violation) == {{"id": "owner_tags_missing"}} with input as inp
	not data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
}

test_no_collection_errors_keeps_violation if {
	resource := {"type": "loadbalancer", "id": "lb-1"}
	every inp in [
		{"resource": resource, "tags": {}},
		{"resource": resource, "tags": {}, "collection": {}},
		untagged_with_errors([]),
	] {
		object.keys(data.compliance_framework.elbv2_ownership_tags.violation) == {{"id": "owner_tags_missing"}} with input as inp
		not data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
	}
}

test_non_loadbalancer_with_tags_error_skipped_for_its_type if {
	inp := {
		"resource": {"type": "listener", "id": "l-1"},
		"collection": {"errors": [{"scope": "tags", "message": "AccessDenied"}]},
	}
	count(data.compliance_framework.elbv2_ownership_tags.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_ownership_tags.skip_reason with input as inp
	contains(reason, "is not a load balancer")
}
