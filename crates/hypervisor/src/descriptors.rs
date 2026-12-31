#![allow(unsafe_code)]

use std::fs;

use crate::Error;

const FIRST_AFTER_STANDARD_STREAMS: i32 = 3;

pub fn close_inherited() -> Result<(), Error> {
    let open: Vec<i32> = fs::read_dir("/proc/self/fd")?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|descriptor| *descriptor >= FIRST_AFTER_STANDARD_STREAMS)
        .collect();
    for descriptor in open {
        unsafe { rustix::io::close(descriptor) };
    }
    Ok(())
}
