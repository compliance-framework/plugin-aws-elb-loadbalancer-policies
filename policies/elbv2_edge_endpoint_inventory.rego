package compliance_framework.elbv2_edge_endpoint_inventory

# METADATA
# title: ELBv2 internet-facing load balancer is inventoried
# description: Checks whether an externally reachable load balancer has DNS inventory evidence and ownership metadata.
# custom:
#   metric_ids:
#     - EDGE_ENDPOINT_INVENTORY
#   controls:
#     - ctrl-cc5-2-005
risk_templates := [{
	"name": "Internet-facing load balancer is not inventoried",
	"title": "Uninventoried Edge Load Balancer Weakens Exposure Management",
	"statement": "An internet-facing load balancer without DNS and ownership inventory can be missed during exposure reviews, incident response, and control validation. Unknown or unowned edge endpoints increase the chance that externally reachable services remain misconfigured or unmanaged.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1059",
		"title": "Insufficient Technical Documentation",
		"url": "https://cwe.mitre.org/data/definitions/1059.html",
	}],
	"remediation": {
		"title": "Inventory externally reachable load balancer endpoints",
		"description": "Record the load balancer DNS name and owner in endpoint inventory so the externally reachable surface can be reviewed and governed.",
		"tasks": [
			{"title": "Confirm the internet-facing load balancer has a DNS name in evidence"},
			{"title": "Add an approved owner or team tag to the load balancer"},
		],
	},
}]

config := object.get(input, "config", {})
resource := object.get(input, "resource", {})
resource_type := object.get(resource, "type", "")
resource_id := object.get(resource, "id", "unknown")
scheme := object.get(config, "scheme", "")
dns_name := object.get(config, "dns_name", "")
tags := object.get(input, "tags", {})
required_owner_tag_keys := data.required_owner_tag_keys # regal ignore:unresolved-reference
unknown_endpoint_scheme_action := data.unknown_endpoint_scheme_action # regal ignore:unresolved-reference

# What the plugin could not read for this record; the fields that depend on it are empty or incomplete.
# Repeated in four policies, not shared: agent libraries before v0.7.1 (plugin-aws-elb v0.1.0 has v0.7.0) evaluate
# every package of the bundle as a policy. collection_errors_test.rego keeps the copies the same.
uncollected_scopes := {scope |
	some collection_error in object.get(input, ["collection", "errors"], [])
	scope := object.get(collection_error, "scope", "")
}

skip_reason := sprintf("Resource type %q is not a load balancer; this policy only applies to loadbalancer records.", [resource_type]) if {
	not resource_type == "loadbalancer"
} else := sprintf("Load balancer %s is internal; edge endpoint inventory applies only to internet-facing load balancers.", [resource_id]) if {
	resource_type == "loadbalancer"
	scheme == "internal"
} else := sprintf("Load balancer %s has unknown scheme %q; edge endpoint inventory applies only when the scheme is known.", [resource_id, scheme]) if {
	resource_type == "loadbalancer"
	unknown_scheme
	unknown_endpoint_scheme_action == "skip"
} else := sprintf("Tags of load balancer %s could not be read; its owner was not checked.", [resource_id]) if {
	# Without a DNS name the load balancer is in violation whatever its tags say, so that is still reported.
	scheme == "internet-facing"
	dns_name_present
	"tags" in uncollected_scopes
}

title := sprintf("Validate ELBv2 edge endpoint inventory for %s", [resource_id])
description := sprintf("Internet-facing load balancer %s must have a DNS name and one of the required ownership tags: %v.", [resource_id, required_owner_tag_keys])

owner_tag_present if {
	some key in required_owner_tag_keys
	value := object.get(tags, key, "")
	trim(value, " \t\r\n") != ""
}

dns_name_present if {
	trim(dns_name, " \t\r\n") != ""
}

unknown_scheme if {
	not scheme == "internet-facing"
	not scheme == "internal"
}

violation[{"id": "dns_not_inventoried"}] if {
	resource_type == "loadbalancer"
	scheme == "internet-facing"
	not dns_name_present
}

violation[{"id": "owner_not_identified"}] if {
	resource_type == "loadbalancer"
	scheme == "internet-facing"
	not "tags" in uncollected_scopes
	not owner_tag_present
}

violation[{"id": "scheme_unknown"}] if {
	resource_type == "loadbalancer"
	unknown_scheme
	not unknown_endpoint_scheme_action == "skip"
}
