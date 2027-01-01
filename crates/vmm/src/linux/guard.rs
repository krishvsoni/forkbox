use std::time::Duration;

use anyhow::{Context, bail};
use forkbox_protocol::sandbox::{DESTROY_ORDER, QUOTA_HELD};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::sleep;

use super::layout::Layout;
use super::ledger::{Ledger, Share};
use super::reaper_log;
use super::shape::Shape;
use super::teardown::{announce, destroy, known, sweep};

const TEARDOWN_GRACE: Duration = Duration::from_secs(300);
const ATTEMPTS: u32 = 5;
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

enum Ending {
    Ordered,
    Abandoned,
}

pub(crate) async fn hold(layout: &Layout, shape: &Shape) -> anyhow::Result<()> {
    let mut hangup = signal(SignalKind::hangup())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let _ignored = signal(SignalKind::interrupt())?;
    let ledger = Ledger::open(layout)?;
    let (reservation, orphans) = {
        let turn = ledger.take_turn()?;
        let orphans = sweep(layout, &ledger, &turn).await?.len();
        let reservation = ledger.reserve(&turn, layout.id(), Share::of(shape))?;
        (reservation, orphans)
    };
    println!("{QUOTA_HELD} {orphans}");
    let lifetime = Duration::from_secs(shape.lifetime_secs) + TEARDOWN_GRACE;
    let ending = tokio::select! {
        ending = owner_decides() => ending,
        _ = hangup.recv() => Ending::Abandoned,
        _ = terminate.recv() => Ending::Abandoned,
        () = sleep(lifetime) => Ending::Abandoned,
    };
    let result = match ending {
        Ending::Ordered => destroy(layout, announce).await,
        Ending::Abandoned => reap(layout).await,
    };
    drop(reservation);
    result
}

pub(crate) async fn sweep_all(layout: &Layout) -> anyhow::Result<()> {
    let ledger = Ledger::open(layout)?;
    let turn = ledger.take_turn()?;
    for id in sweep(layout, &ledger, &turn).await? {
        println!("{id}");
    }
    Ok(())
}

pub(crate) fn health(layout: &Layout) -> anyhow::Result<()> {
    let ledger = Ledger::open(layout)?;
    let _turn = ledger.take_turn()?;
    let (mut running, mut abandoned) = (0, 0);
    for id in known(layout, &ledger)? {
        if ledger.is_owned(&id)? {
            running += 1;
        } else {
            abandoned += 1;
        }
    }
    let past = reaper_log::tally(layout)?;
    println!("{running} {abandoned} {} {}", past.removed, past.stuck);
    Ok(())
}

async fn owner_decides() -> Ending {
    let mut line = String::new();
    let mut input = BufReader::new(tokio::io::stdin());
    match input.read_line(&mut line).await {
        Ok(_) if line.trim() == DESTROY_ORDER => Ending::Ordered,
        _ => Ending::Abandoned,
    }
}

async fn reap(layout: &Layout) -> anyhow::Result<()> {
    for _ in 0..ATTEMPTS {
        if destroy(layout, |_| ()).await.is_ok() {
            reaper_log::note(layout, true);
            return Ok(());
        }
        sleep(RETRY_INTERVAL).await;
    }
    reaper_log::note(layout, false);
    bail!("the sandbox could not be removed, so its share stays reserved");
}

pub(crate) async fn destroy_now(layout: &Layout) -> anyhow::Result<()> {
    destroy(layout, announce)
        .await
        .context("cannot destroy the sandbox")
}
