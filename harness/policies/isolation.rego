package forkbox.isolation

import rego.v1

default decision := {
	"required_tier": "micro_vm",
	"reason": "code is treated as hostile",
}

always_hostile := {"message-triage"}

decision := {
	"required_tier": "user_space_kernel",
	"reason": "untrusted code needs a kernel of its own",
} if {
	input.trust == "untrusted"
	not input.workflow in always_hostile
}

decision := {
	"required_tier": "container",
	"reason": "the operator vouches for this code",
} if {
	input.trust == "trusted"
	not input.workflow in always_hostile
	input.tenant == "local"
}

decision := {
	"required_tier": "process",
	"reason": "the operator wrote this code and runs it on their own machine",
} if {
	input.trust == "own"
	not input.workflow in always_hostile
	input.tenant == "local"
}
