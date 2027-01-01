use std::time::Duration;

use forkbox_core::trust::Untrusted;
use forkbox_protocol::export::{RefusalCause, Reply, Request};
use forkbox_protocol::frame::{EXPORT_FRAME_LIMIT, read_frame, write_frame};
use forkbox_protocol::sandbox::IMPORT_DONE;
use tokio::time::timeout;

use crate::driver::{Channel, Exported, SandboxError};

const DEADLINE: Duration = Duration::from_secs(30);

pub(crate) async fn wait_for_exporter(channel: &mut Channel) -> Result<(), SandboxError> {
    let ready = read_frame::<Reply, _>(&mut channel.reader, EXPORT_FRAME_LIMIT);
    match timeout(DEADLINE, ready).await {
        Ok(Ok(Reply::Ready)) => Ok(()),
        Ok(Ok(_)) => Err(export_failure("unexpected handshake")),
        Ok(Err(error)) => Err(export_failure(&error.to_string())),
        Err(_) => Err(SandboxError::Timeout("export helper")),
    }
}

pub(crate) async fn request_export(
    channel: &mut Channel,
    path: &str,
    max_bytes: u64,
) -> Result<Exported, SandboxError> {
    let request = Request {
        path: path.to_owned(),
        max_bytes,
    };
    let round_trip = async {
        write_frame(&mut channel.writer, &request, EXPORT_FRAME_LIMIT).await?;
        read_frame::<Reply, _>(&mut channel.reader, EXPORT_FRAME_LIMIT).await
    };
    let reply = timeout(DEADLINE, round_trip)
        .await
        .map_err(|_| SandboxError::Timeout("export"))?
        .map_err(|error| export_failure(&error.to_string()))?;
    match reply {
        Reply::File { content } if content.len() as u64 <= max_bytes => {
            Ok(Exported::File(Untrusted::new(content)))
        }
        Reply::File { .. } => Ok(Exported::Refused {
            cause: RefusalCause::TooLarge,
            reason: "file is over the size limit".into(),
        }),
        Reply::Missing => Ok(Exported::Missing),
        Reply::Refused { cause, reason } => Ok(Exported::Refused { cause, reason }),
        Reply::Ready => Err(export_failure("unexpected reply")),
    }
}

pub(crate) fn with_length(archive: &[u8]) -> Vec<u8> {
    let length = archive.len() as u64;
    [length.to_be_bytes().as_slice(), archive].concat()
}

pub(crate) fn confirm_import(reply: &str) -> Result<(), SandboxError> {
    if reply == IMPORT_DONE {
        Ok(())
    } else {
        Err(SandboxError::Backend {
            operation: "source import",
            detail: "guest did not confirm the import".into(),
        })
    }
}

pub(crate) fn export_failure(detail: &str) -> SandboxError {
    SandboxError::Backend {
        operation: "export",
        detail: detail.to_owned(),
    }
}
