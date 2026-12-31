package forkbox.isolation

import rego.v1

default decision := {
	"required_tier": "micro_vm",
	"reason": "code is treated as hostile",
}

decision := {
	"required_tier": "user_space_kernel",
	"reason": "untrusted code needs a kernel of its own",
} if {
	input.trust == "untrusted"
}

decision := {
	"required_tier": "container",
	"reason": "the operator vouches for this code",
} if {
	input.trust == "trusted"
	input.tenant == "local"
}

decision := {
	"required_tier": "process",
	"reason": "the operator wrote this code and runs it on their own machine",
} if {
	input.trust == "own"
	input.tenant == "local"
}
