#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

const HARDWARE: &str = "/dev/hwrng";
const POOL: &str = "/dev/urandom";
const MORE_THAN_BUFFERED: usize = 512;
const ADD_ENTROPY: u32 = 0x4008_5203;
const RESEED: u32 = 0x5207;
const SEED: usize = 64;

#[repr(C)]
struct Credit {
    bits: libc::c_int,
    size: libc::c_int,
    bytes: [u8; SEED],
}

pub(super) fn renew(seed: &[u8; SEED]) -> io::Result<()> {
    let mut pool = OpenOptions::new().write(true).open(POOL)?;
    if Path::new(HARDWARE).exists() {
        let mut fresh = [0u8; MORE_THAN_BUFFERED];
        File::open(HARDWARE)?.read_exact(&mut fresh)?;
        pool.write_all(&fresh)?;
    }
    let credit = Credit {
        bits: 256,
        size: SEED as libc::c_int,
        bytes: *seed,
    };
    let descriptor = pool.as_raw_fd();
    check(unsafe { libc::ioctl(descriptor, ADD_ENTROPY as _, &raw const credit) })?;
    check(unsafe { libc::ioctl(descriptor, RESEED as _) })
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
