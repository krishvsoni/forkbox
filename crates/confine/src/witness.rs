#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use rustix::thread::set_no_new_privs;
use seccompiler::{BpfProgram, sock_filter};

use crate::ConfineError;

const SET_FILTER: libc::c_ulong = 1;
const NEW_LISTENER: libc::c_ulong = 1 << 3;
const RETURN: u16 = 0x06;
const NOTIFY: u32 = 0x7fc0_0000;
pub(crate) const RECEIVE: u32 = 0xc050_2100;
pub(crate) const ANSWER: u32 = 0xc018_2101;

#[repr(C)]
struct Program {
    length: libc::c_ushort,
    instructions: *const sock_filter,
}

#[repr(C)]
#[derive(Default)]
struct Call {
    id: u64,
    pid: u32,
    flags: u32,
    number: i32,
    architecture: u32,
    instruction: u64,
    arguments: [u64; 6],
}

#[repr(C)]
struct Verdict {
    id: u64,
    value: i64,
    error: i32,
    flags: u32,
}

pub(crate) fn install(mut program: BpfProgram, refusal: u32) -> Result<OwnedFd, ConfineError> {
    for step in &mut program {
        if step.code == RETURN && step.k == refusal {
            step.k = NOTIFY;
        }
    }
    let length = libc::c_ushort::try_from(program.len())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let program = Program {
        length,
        instructions: program.as_ptr(),
    };
    set_no_new_privs(true)?;
    let listener = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SET_FILTER,
            NEW_LISTENER,
            &raw const program,
        )
    };
    let listener = i32::try_from(listener).unwrap_or(-1);
    if listener < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(listener) })
}

pub fn refuse_all(listener: &OwnedFd, mut refused: impl FnMut()) -> io::Result<()> {
    let descriptor = listener.as_raw_fd();
    loop {
        let mut call = Call::default();
        let received = unsafe { libc::ioctl(descriptor, RECEIVE as _, &raw mut call) };
        if received < 0 {
            match io::Error::last_os_error() {
                error if is_passing(&error) => continue,
                error => return Err(error),
            }
        }
        refused();
        let verdict = Verdict {
            id: call.id,
            value: 0,
            error: -libc::EPERM,
            flags: 0,
        };
        let answered = unsafe { libc::ioctl(descriptor, ANSWER as _, &raw const verdict) };
        if answered < 0 {
            let error = io::Error::last_os_error();
            if !is_passing(&error) {
                return Err(error);
            }
        }
    }
}

fn is_passing(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EINTR | libc::ENOENT))
}
