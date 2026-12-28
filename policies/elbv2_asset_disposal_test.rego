package compliance_framework.elbv2_asset_disposal_test

test_gate_false_never_fails if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "config": {"state": "failed"}}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp
}

test_active_state_ok_when_gate_true if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "config": {"state": "active"}}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_failed_state_with_delete_event_ok if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"state": "failed"},
		"dynamic": {"cloudtrail_events": [{"event_name": "DeleteLoadBalancer"}]},
	}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_failed_state_with_listener_delete_event_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"state": "failed"},
		"dynamic": {"cloudtrail_events": [{"event_name": "DeleteListener"}]},
	}
	data.compliance_framework.elbv2_asset_disposal.violation[{"id": "disposal_process_unverified"}] with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_failed_state_with_rule_delete_event_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"state": "failed"},
		"dynamic": {"cloudtrail_events": [{"event_name": "DeleteRule"}]},
	}
	data.compliance_framework.elbv2_asset_disposal.violation[{"id": "disposal_process_unverified"}] with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_failed_state_with_configured_disposal_delete_event_ok if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"state": "failed"},
		"dynamic": {"cloudtrail_events": [{"event_name": "RemoveLoadBalancer"}]},
	}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true with data.disposal_delete_event_names as ["RemoveLoadBalancer"] # regal ignore:unresolved-reference
}

test_failed_state_without_delete_event_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"config": {"state": "failed"},
		"dynamic": {"cloudtrail_events": [{"event_name": "ModifyLoadBalancerAttributes"}]},
	}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 1 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_non_loadbalancer_record_skipped if {
	inp := {"resource": {"type": "listener", "id": "l-1"}}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp
}

# A load balancer record as the plugin sends it when a lookup failed: the events read so far and the reason.
record_with_errors(state, events, errors) := {
	"resource": {"type": "loadbalancer", "id": "lb-1"},
	"config": {"state": state},
	"dynamic": {"cloudtrail_events": events},
	"collection": {"errors": errors},
}

tags_error := {"scope": "tags", "message": "AccessDenied"}

cloudtrail_error := {"scope": "cloudtrail_events", "message": "AccessDenied"}

test_cloudtrail_events_not_collected_skipped if {
	inp := record_with_errors("failed", [], [cloudtrail_error])
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

test_cloudtrail_events_and_tags_not_collected_skipped if {
	inp := record_with_errors("failed", [], [tags_error, cloudtrail_error])
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

# The plugin keeps the pages it read before the lookup failed.
test_partly_collected_cloudtrail_events_skipped if {
	inp := record_with_errors("failed", [{"event_name": "ModifyLoadBalancerAttributes"}], [cloudtrail_error])
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_delete_event_read_before_cloudtrail_error_skipped if {
	inp := record_with_errors("failed", [{"event_name": "DeleteLoadBalancer"}], [cloudtrail_error])
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

test_gate_false_with_cloudtrail_error_passes if {
	inp := record_with_errors("failed", [], [cloudtrail_error])
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as false # regal ignore:unresolved-reference
	not data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as false # regal ignore:unresolved-reference
}

test_active_or_provisioning_state_with_cloudtrail_error_passes if {
	every state in ["active", "provisioning"] {
		inp := record_with_errors(state, [], [cloudtrail_error])
		count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
		not data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	}
}

test_unrelated_collection_errors_keep_violation if {
	inp := record_with_errors("failed", [], [tags_error, {"scope": "describe_listeners", "message": "AccessDenied"}])
	object.keys(data.compliance_framework.elbv2_asset_disposal.violation) == {{"id": "disposal_process_unverified"}} with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	not data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
}

test_no_collection_errors_keeps_violation if {
	resource := {"type": "loadbalancer", "id": "lb-1"}
	every inp in [
		{"resource": resource, "config": {"state": "failed"}},
		{"resource": resource, "config": {"state": "failed"}, "collection": {}},
		record_with_errors("failed", [], []),
	] {
		object.keys(data.compliance_framework.elbv2_asset_disposal.violation) == {{"id": "disposal_process_unverified"}} with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
		not data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	}
}

test_non_loadbalancer_with_cloudtrail_error_skipped_for_its_type if {
	inp := {"resource": {"type": "listener", "id": "l-1"}, "collection": {"errors": [cloudtrail_error]}}
	count(data.compliance_framework.elbv2_asset_disposal.violation) == 0 with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_asset_disposal.skip_reason with input as inp with data.require_disposal_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "is not a load balancer")
}
