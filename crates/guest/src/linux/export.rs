use std::fs::File;
use std::io::Read;

use forkbox_protocol::export::{RefusalCause, Reply, Request};
use forkbox_protocol::frame::{EXPORT_FRAME_LIMIT, read_frame, write_frame};
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use rustix::io::Errno;

use super::{GuestError, WORKSPACE};

pub(super) async fn serve() -> Result<(), GuestError> {
    let mut reader = tokio::io::stdin();
    let mut writer = tokio::io::stdout();
    write_frame(&mut writer, &Reply::Ready, EXPORT_FRAME_LIMIT).await?;
    let request: Request = read_frame(&mut reader, EXPORT_FRAME_LIMIT).await?;
    let reply = extract(&request)?;
    write_frame(&mut writer, &reply, EXPORT_FRAME_LIMIT).await?;
    Ok(())
}

fn extract(request: &Request) -> Result<Reply, GuestError> {
    let root = open(
        WORKSPACE,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let opened = openat2(
        &root,
        request.path.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    );
    let file = match opened {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(Reply::Missing),
        Err(Errno::LOOP) => {
            return Ok(refused(
                RefusalCause::UnsafePath,
                "path goes through a symlink",
            ));
        }
        Err(Errno::XDEV) => {
            return Ok(refused(
                RefusalCause::UnsafePath,
                "path leaves the workspace",
            ));
        }
        Err(error) => {
            return Ok(refused(
                RefusalCause::Failed,
                &format!("open failed: {error}"),
            ));
        }
    };
    let stat = fstat(&file).map_err(std::io::Error::from)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Ok(refused(RefusalCause::NotAFile, "not a regular file"));
    }
    let mut content = Vec::new();
    File::from(file)
        .take(request.max_bytes.saturating_add(1))
        .read_to_end(&mut content)?;
    if content.len() as u64 > request.max_bytes {
        return Ok(refused(
            RefusalCause::TooLarge,
            "file is over the size limit",
        ));
    }
    Ok(Reply::File { content })
}

fn refused(cause: RefusalCause, reason: &str) -> Reply {
    Reply::Refused {
        cause,
        reason: reason.to_owned(),
    }
}
