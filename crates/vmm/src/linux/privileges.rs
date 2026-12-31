use anyhow::{Context, bail};
use rustix::process::{
    Gid, Resource, Rlimit, Signal, Uid, getppid, set_parent_process_death_signal, setrlimit,
};
use rustix::thread::{
    CapabilitySet, capability_is_in_bounding_set, remove_capability_from_bounding_set,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};

pub(crate) const NEVER_DUMP: u64 = 1;

pub(crate) fn drop_all(user: u32, open_files: u32) -> anyhow::Result<()> {
    limit(Resource::Nofile, u64::from(open_files))?;
    limit(Resource::Core, NEVER_DUMP)?;
    for index in 0..u64::BITS {
        let capability = CapabilitySet::from_bits_retain(1 << index);
        if capability_is_in_bounding_set(capability).unwrap_or(false) {
            remove_capability_from_bounding_set(capability).context("cannot drop a capability")?;
        }
    }
    let (uid, gid) = (Uid::from_raw(user), Gid::from_raw(user));
    set_thread_groups(&[])?;
    set_thread_res_gid(gid, gid, gid)?;
    set_thread_res_uid(uid, uid, uid)?;
    set_no_new_privs(true)?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid().is_some() {
        bail!("sandbox is not the first process of its namespace");
    }
    Ok(())
}

fn limit(resource: Resource, value: u64) -> anyhow::Result<()> {
    let limit = Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    Ok(setrlimit(resource, limit)?)
}
