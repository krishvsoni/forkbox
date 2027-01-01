use forkbox_core::isolation::IsolationTier;
use forkbox_harness::Config;
use forkbox_sandbox::IsolationDriver;

use crate::local_drivers;
use crate::options::PolicyOptions;

struct Profile {
    name: &'static str,
    boundary: &'static str,
    exposed: &'static str,
    cost: &'static str,
    fits: &'static str,
}

fn profile(tier: IsolationTier) -> Profile {
    match tier {
        IsolationTier::Process => Profile {
            name: "Process",
            boundary: "none, runs this machine's own programs with a limited view",
            exposed: "the system calls the filter allows, and any installed file users can read",
            cost: "lightest start, highest density",
            fits: "your own code",
        },
        IsolationTier::Container => Profile {
            name: "Container",
            boundary: "none, shares the host kernel with a limited view",
            exposed: "the system calls the filter allows",
            cost: "light start, high density",
            fits: "code you trust",
        },
        IsolationTier::UserSpaceKernel => Profile {
            name: "User-space kernel",
            boundary: "a user-space kernel between code and host",
            exposed: "that kernel and its few host system calls",
            cost: "light start, extra cost per system call",
            fits: "untrusted code",
        },
        IsolationTier::MicroVm => Profile {
            name: "MicroVM",
            boundary: "its own kernel behind KVM",
            exposed: "the VM engine, its virtual devices and the command channel",
            cost: "restores a saved kernel, reserves memory",
            fits: "hostile code",
        },
    }
}

pub async fn show(options: &PolicyOptions) -> anyhow::Result<()> {
    let path = options.harness.join("policies").join("default.toml");
    let drivers = local_drivers(&Config::load(&path)?.isolation);
    for tier in IsolationTier::ALL {
        let here = match drivers.iter().find(|driver| driver.tier() == tier) {
            Some(driver) => match driver.probe().await {
                Ok(()) => "ready".to_owned(),
                Err(error) => format!("not usable, {error}"),
            },
            None => "no driver, a stronger tier is used instead".to_owned(),
        };
        let Profile {
            name,
            boundary,
            exposed,
            cost,
            fits,
        } = profile(tier);
        println!("{name}");
        println!("  kernel boundary  {boundary}");
        println!("  can be attacked  {exposed}");
        println!("  cost             {cost}");
        println!("  fits             {fits}");
        println!("  here             {here}\n");
    }
    Ok(())
}

pub async fn sweep(options: &PolicyOptions) -> anyhow::Result<()> {
    let path = options.harness.join("policies").join("default.toml");
    let [driver, ..] = local_drivers(&Config::load(&path)?.isolation);
    let swept = driver.sweep().await?;
    for sandbox in &swept {
        println!("removed {sandbox}");
    }
    println!("{} abandoned sandboxes removed", swept.len());
    Ok(())
}
