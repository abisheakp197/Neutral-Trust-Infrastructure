package nti

import rego.v1

# Same decision shape as TrustEngine.evaluate() in ube-foundation: deny unless
# the actor holds the capability and any value limit for it is respected.
default allow := false

capability_granted if {
	some capability in data.grants[input.actor]
	capability == input.capability
}

within_limit if {
	not input.input.amount
}

within_limit if {
	input.input.amount <= data.value_limits[input.capability]
}

allow if {
	capability_granted
	within_limit
}

reason := "granted" if allow

reason := "over_limit" if {
	not allow
	capability_granted
	not within_limit
}

reason := "no cap" if {
	not allow
	not capability_granted
}

decision := {"decision": "Allow", "reason": reason} if allow
decision := {"decision": "Deny", "reason": reason} if not allow
