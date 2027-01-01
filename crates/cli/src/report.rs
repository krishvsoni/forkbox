use std::path::Path;

use forkbox_harness::Config;
use forkbox_report::{Health, load, prometheus, summarize, text, timeline};
use forkbox_sandbox::SandboxError;

use crate::local_drivers;
use crate::options::{ReportFormat, ReportOptions};

pub async fn show(options: &ReportOptions) -> anyhow::Result<()> {
    let logs = load(&options.records, options.run.as_deref())?;
    let machine = match health(&options.policy.harness).await? {
        Ok(health) => Some(health),
        Err(error) => {
            eprintln!("forkbox: cannot ask this machine about its sandboxes: {error}");
            None
        }
    };
    let report = summarize(&logs, machine);
    match options.format {
        ReportFormat::Text => {
            if options.run.is_some() {
                print!("{}", timeline(&logs));
            }
            print!("{}", text(&report));
        }
        ReportFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        ReportFormat::Prometheus => print!("{}", prometheus(&report)),
    }
    Ok(())
}

async fn health(harness: &Path) -> anyhow::Result<Result<Health, SandboxError>> {
    let config = Config::load(&harness.join("policies").join("default.toml"))?;
    let [driver, ..] = local_drivers(&config.isolation);
    Ok(driver.health().await.map(|seen| Health {
        running: seen.running,
        abandoned: seen.abandoned,
        removed: seen.removed,
        stuck: seen.stuck,
    }))
}
