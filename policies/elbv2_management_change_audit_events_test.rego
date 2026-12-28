package compliance_framework.elbv2_management_change_audit_events_test

test_gate_false_never_fails if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}}
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp
}

test_management_events_ok_when_gate_true if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"dynamic": {"cloudtrail_events": [{
			"event_name": "ModifyListener",
			"event_time": "2026-05-01T00:00:00Z",
			"user_identity_arn": "arn:aws:iam::123456789012:role/admin",
		}]},
	}
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
}

test_management_events_missing_violation if {
	inp := {"resource": {"type": "loadbalancer", "id": "lb-1"}, "dynamic": {"cloudtrail_events": []}}
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 1 with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_management_change_audit_events.violation[{"id": "management_events_missing"}] with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
}

test_management_event_unattributable_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"dynamic": {"cloudtrail_events": [{
			"event_name": "ModifyRule",
			"event_time": "2026-05-01T00:00:00Z",
			"user_identity_arn": "",
		}]},
	}
	data.compliance_framework.elbv2_management_change_audit_events.violation[{"id": "management_event_unattributable"}] with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
}

test_management_event_stale_violation if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"dynamic": {"cloudtrail_events": [{
			"event_name": "ModifyListener",
			"event_time": "2026-01-01T00:00:00Z",
			"user_identity_arn": "arn:aws:iam::123456789012:role/admin",
		}]},
	}
	data.compliance_framework.elbv2_management_change_audit_events.violation[{"id": "management_event_stale"}] with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
}

test_management_event_with_malformed_timestamp_stale if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"dynamic": {"cloudtrail_events": [{
			"event_name": "ModifyListener",
			"event_time": "not-a-valid-timestamp",
			"user_identity_arn": "arn:aws:iam::123456789012:role/admin",
		}]},
	}
	data.compliance_framework.elbv2_management_change_audit_events.violation[{"id": "management_event_stale"}] with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
}

test_non_default_review_window if {
	inp := {
		"resource": {"type": "loadbalancer", "id": "lb-1"},
		"dynamic": {"cloudtrail_events": [{
			"event_name": "ModifyListener",
			"event_time": "2026-05-01T00:00:00Z",
			"user_identity_arn": "arn:aws:iam::123456789012:role/admin",
		}]},
	}
	data.compliance_framework.elbv2_management_change_audit_events.violation[{"id": "management_event_stale"}] with input as inp with data.require_management_audit_events as true with data.change_review_window_days as 7 with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
}

test_non_loadbalancer_record_skipped if {
	inp := {"resource": {"type": "listener", "id": "l-1"}}
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp
}

# A load balancer record as the plugin sends it when a lookup failed: the events read so far and the reason.
record_with_errors(events, errors) := {
	"resource": {"type": "loadbalancer", "id": "lb-1"},
	"dynamic": {"cloudtrail_events": events},
	"collection": {"errors": errors},
}

tags_error := {"scope": "tags", "message": "AccessDenied"}

cloudtrail_error := {"scope": "cloudtrail_events", "message": "AccessDenied"}

test_cloudtrail_events_not_collected_skipped if {
	inp := record_with_errors([], [cloudtrail_error])
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

test_cloudtrail_events_and_tags_not_collected_skipped if {
	inp := record_with_errors([], [tags_error, cloudtrail_error])
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

# The plugin keeps the pages it read before the lookup failed; this event is both unattributable and stale.
test_partly_collected_cloudtrail_events_skipped if {
	inp := record_with_errors(
		[{"event_name": "ModifyListener", "event_time": "2026-01-01T00:00:00Z", "user_identity_arn": ""}],
		[cloudtrail_error],
	)
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
	data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
}

test_unattributable_event_read_before_cloudtrail_error_skipped if {
	inp := record_with_errors(
		[{"event_name": "ModifyListener", "event_time": "2026-05-01T00:00:00Z", "user_identity_arn": ""}],
		[cloudtrail_error],
	)
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true with data.now as time.parse_rfc3339_ns("2026-05-27T00:00:00Z") # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "CloudTrail events for load balancer lb-1 could not be read")
}

test_gate_false_with_cloudtrail_error_passes if {
	inp := record_with_errors([], [cloudtrail_error])
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as false # regal ignore:unresolved-reference
	not data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as false # regal ignore:unresolved-reference
}

test_unrelated_collection_errors_keep_violation if {
	inp := record_with_errors([], [tags_error, {"scope": "describe_listeners", "message": "AccessDenied"}])
	object.keys(data.compliance_framework.elbv2_management_change_audit_events.violation) == {{"id": "management_events_missing"}} with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	not data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
}

test_no_collection_errors_keeps_violation if {
	resource := {"type": "loadbalancer", "id": "lb-1"}
	every inp in [
		{"resource": resource},
		{"resource": resource, "collection": {}},
		record_with_errors([], []),
	] {
		object.keys(data.compliance_framework.elbv2_management_change_audit_events.violation) == {{"id": "management_events_missing"}} with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
		not data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	}
}

test_non_loadbalancer_with_cloudtrail_error_skipped_for_its_type if {
	inp := {"resource": {"type": "listener", "id": "l-1"}, "collection": {"errors": [cloudtrail_error]}}
	count(data.compliance_framework.elbv2_management_change_audit_events.violation) == 0 with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	reason := data.compliance_framework.elbv2_management_change_audit_events.skip_reason with input as inp with data.require_management_audit_events as true # regal ignore:unresolved-reference
	contains(reason, "is not a load balancer")
}
