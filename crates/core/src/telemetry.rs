use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::event::HostEvent;
use crate::identity::RunIdentity;

#[derive(Clone)]
pub struct Telemetry {
    ledger: Arc<Mutex<Ledger>>,
}

struct Ledger {
    identity: RunIdentity,
    file: File,
    sequence: u64,
    turn: u32,
    healthy: bool,
}

#[derive(Serialize)]
struct Record<'a> {
    sequence: u64,
    at_ms: u128,
    #[serde(flatten)]
    identity: &'a RunIdentity,
    turn: u32,
    #[serde(flatten)]
    event: &'a HostEvent,
}

impl Telemetry {
    pub fn create(path: &Path, identity: RunIdentity) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            ledger: Arc::new(Mutex::new(Ledger {
                identity,
                file,
                sequence: 0,
                turn: 0,
                healthy: true,
            })),
        })
    }

    pub fn begin_turn(&self, turn: u32) {
        self.lock().turn = turn;
    }

    pub fn record(&self, event: HostEvent) {
        let mut ledger = self.lock();
        if let Err(error) = ledger.append(&event) {
            ledger.healthy = false;
            eprintln!("host telemetry write failed: {error}");
        }
    }

    pub fn identity(&self) -> RunIdentity {
        self.lock().identity.clone()
    }

    pub fn is_healthy(&self) -> bool {
        self.lock().healthy
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Ledger {
    fn append(&mut self, event: &HostEvent) -> io::Result<()> {
        self.sequence += 1;
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis());
        let mut line = serde_json::to_vec(&Record {
            sequence: self.sequence,
            at_ms,
            identity: &self.identity,
            turn: self.turn,
            event,
        })?;
        line.push(b'\n');
        self.file.write_all(&line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{OperatorId, TenantId};

    #[test]
    fn records_are_ordered_and_carry_identity_and_turn() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("host.jsonl");
        let identity = RunIdentity::new(
            TenantId::parse("t1").unwrap(),
            OperatorId::parse("dev_19").unwrap(),
        );
        let telemetry = Telemetry::create(&path, identity.clone()).unwrap();
        telemetry.record(HostEvent::RunFinished);
        telemetry.begin_turn(3);
        telemetry.record(HostEvent::RunFinished);

        let text = std::fs::read_to_string(&path).unwrap();
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows[0]["sequence"], 1);
        assert_eq!(rows[1]["sequence"], 2);
        assert_eq!(rows[1]["turn"], 3);
        assert_eq!(rows[1]["run"], identity.run.as_str());
        assert!(telemetry.is_healthy());
    }
}
