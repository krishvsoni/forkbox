use anyhow::bail;
use forkbox_confine::capabilities::clear_bounding_set;
use rustix::process::{
    Gid, Resource, Rlimit, Signal, Uid, getppid, set_parent_process_death_signal, setrlimit,
};
use rustix::thread::{set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid};

pub(crate) const NEVER_DUMP: u64 = 1;

pub(crate) fn drop_all(user: u32, open_files: u32) -> anyhow::Result<()> {
    limit(Resource::Nofile, u64::from(open_files))?;
    limit(Resource::Core, NEVER_DUMP)?;
    clear_bounding_set()?;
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
