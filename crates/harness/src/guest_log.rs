use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use forkbox_protocol::control::CommandOutput;
use serde_json::json;

pub struct GuestLog {
    file: File,
}

impl GuestLog {
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(path)?;
        Ok(Self { file })
    }

    pub fn append(&mut self, program: &str, output: &CommandOutput) -> io::Result<()> {
        let record = json!({
            "trust": "untrusted_guest_output",
            "program": program,
            "output": output,
        });
        writeln!(self.file, "{record}")
    }
}
