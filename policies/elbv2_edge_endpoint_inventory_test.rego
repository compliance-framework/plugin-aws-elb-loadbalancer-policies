package compliance_framework.elbv2_edge_endpoint_inventory_test

test_internet_facing_inventory_ok if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internet-facing", "dns_name": "lb.example.elb.amazonaws.com"},
		"tags": {"owner": "platform"},
	}
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
}

test_missing_dns_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internet-facing", "dns_name": ""},
		"tags": {"owner": "platform"},
	}
	data.compliance_framework.elbv2_edge_endpoint_inventory.violation[{"id": "dns_not_inventoried"}] with input as inp
}

test_missing_owner_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internet-facing", "dns_name": "lb.example.elb.amazonaws.com"},
		"tags": {},
	}
	data.compliance_framework.elbv2_edge_endpoint_inventory.violation[{"id": "owner_not_identified"}] with input as inp
}

test_missing_dns_and_owner_returns_two_violations if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internet-facing", "dns_name": ""},
		"tags": {},
	}
	violations := data.compliance_framework.elbv2_edge_endpoint_inventory.violation with input as inp
	violations[{"id": "dns_not_inventoried"}]
	violations[{"id": "owner_not_identified"}]
	count(violations) == 2
}

test_internal_loadbalancer_skipped if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internal"},
	}
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
	data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
}

test_missing_scheme_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {},
	}
	data.compliance_framework.elbv2_edge_endpoint_inventory.violation[{"id": "scheme_unknown"}] with input as inp
}

test_unexpected_scheme_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "private"},
	}
	data.compliance_framework.elbv2_edge_endpoint_inventory.violation[{"id": "scheme_unknown"}] with input as inp
}

test_unknown_scheme_can_be_configured_to_skip if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "private"},
	}
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp with data.unknown_endpoint_scheme_action as "skip" # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp with data.unknown_endpoint_scheme_action as "skip" # regal ignore:unresolved-reference
}

test_non_default_owner_key if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"scheme": "internet-facing", "dns_name": "lb.example.elb.amazonaws.com"},
		"tags": {"service-owner": "platform"},
	}
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp with data.required_owner_tag_keys as ["service-owner"] # regal ignore:unresolved-reference
}

test_non_loadbalancer_record_skipped if {
	inp := {"resource": {"type": "listener", "id": "l-1"}}
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
	data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
}

# A load balancer record as the plugin sends it when tags could not be read: empty tags and the reason.
untagged_with_errors(config, errors) := {
	"resource": {"type": "loadbalancer", "id": "lb-1"},
	"config": config,
	"tags": {},
	"collection": {"errors": errors},
}

tags_error := {"scope": "tags", "message": "AccessDenied"}

cloudtrail_error := {"scope": "cloudtrail_events", "message": "AccessDenied"}

inventoried_config := {"scheme": "internet-facing", "dns_name": "lb.example.elb.amazonaws.com"}

test_tags_not_collected_skipped if {
	inp := untagged_with_errors(inventoried_config, [tags_error])
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
	contains(reason, "Tags of load balancer lb-1 could not be read")
}

test_tags_and_cloudtrail_events_not_collected_skipped if {
	inp := untagged_with_errors(inventoried_config, [cloudtrail_error, tags_error])
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
	contains(reason, "Tags of load balancer lb-1 could not be read")
}

# A missing DNS name is a violation whatever the tags say, but nothing may be said about the owner.
test_missing_dns_reported_when_tags_not_collected if {
	inp := untagged_with_errors({"scheme": "internet-facing", "dns_name": ""}, [tags_error])
	object.keys(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == {{"id": "dns_not_inventoried"}} with input as inp
	not data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
}

test_unrelated_collection_errors_keep_violation if {
	inp := untagged_with_errors(inventoried_config, [
		cloudtrail_error,
		{"scope": "describe_listeners", "message": "AccessDenied"},
	])
	object.keys(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == {{"id": "owner_not_identified"}} with input as inp
	not data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
}

test_no_collection_errors_keeps_violation if {
	resource := {"type": "loadbalancer", "id": "lb-1"}
	every inp in [
		{"resource": resource, "config": inventoried_config, "tags": {}},
		{"resource": resource, "config": inventoried_config, "tags": {}, "collection": {}},
		untagged_with_errors(inventoried_config, []),
	] {
		object.keys(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == {{"id": "owner_not_identified"}} with input as inp
		not data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
	}
}

test_internal_loadbalancer_with_tags_error_skipped_as_internal if {
	inp := untagged_with_errors({"scheme": "internal", "dns_name": "lb.example.elb.amazonaws.com"}, [tags_error])
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp
	reason := data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
	contains(reason, "is internal")
}

test_unknown_scheme_with_tags_error_keeps_violation if {
	inp := untagged_with_errors({"scheme": "private", "dns_name": "lb.example.elb.amazonaws.com"}, [tags_error])
	object.keys(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == {{"id": "scheme_unknown"}} with input as inp
	not data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp
}

test_unknown_scheme_skip_with_tags_error_keeps_its_reason if {
	inp := untagged_with_errors({"scheme": "private", "dns_name": "lb.example.elb.amazonaws.com"}, [tags_error])
	count(data.compliance_framework.elbv2_edge_endpoint_inventory.violation) == 0 with input as inp with data.unknown_endpoint_scheme_action as "skip" # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_edge_endpoint_inventory.skip_reason with input as inp with data.unknown_endpoint_scheme_action as "skip" # regal ignore:unresolved-reference
	contains(reason, "unknown scheme")
}
