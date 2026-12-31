package forkbox.isolation

import rego.v1

default decision := {
	"required_tier": "micro_vm",
	"reason": "code is treated as hostile",
}
