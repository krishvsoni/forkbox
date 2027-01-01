#![allow(clippy::unwrap_used)]

mod support;

use support::attack;

const DEADLINE_SECS: u32 = 12;
const SLOW_DEADLINE_SECS: u32 = 30;

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_micro_vm_holds_every_limit() {
    let guest = attack("hostile", "micro_vm", DEADLINE_SECS);
    assert!(guest.contains("setuid files: 0"), "{guest}");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_user_space_kernel_holds_every_limit() {
    let guest = attack("untrusted", "user_space_kernel", SLOW_DEADLINE_SECS);
    assert!(guest.contains("setuid files: 0"), "{guest}");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_container_holds_every_limit() {
    let guest = attack("trusted", "container", DEADLINE_SECS);
    assert!(guest.contains("setuid files: 0"), "{guest}");
}

#[test]
#[ignore = "needs cgroup v2, node, npm, git and python3 on the machine, and the files from guest/install.sh"]
fn a_process_holds_every_limit() {
    attack("own", "process", DEADLINE_SECS);
}
