#![allow(unsafe_code)]

use std::ffi::c_void;
use std::os::fd::OwnedFd;
use std::ptr;
use std::sync::atomic::{AtomicU16, Ordering};

use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::VmFd;
use rustix::mm::{Advice, MapFlags, ProtFlags, madvise, mmap, mmap_anonymous, munmap};

use crate::Error;

pub(crate) struct GuestMemory {
    base: *mut u8,
    size: usize,
    start: u64,
}

unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    pub(crate) fn new(size: usize) -> Result<Self, Error> {
        let flags = MapFlags::PRIVATE | MapFlags::NORESERVE;
        let access = ProtFlags::READ | ProtFlags::WRITE;
        let base = unsafe { mmap_anonymous(ptr::null_mut(), size, access, flags)? };
        let memory = Self {
            base: base.cast(),
            size,
            start: 0,
        };
        unsafe { madvise(base, size, Advice::LinuxDontDump)? };
        Ok(memory)
    }

    pub(crate) fn mapped(
        file: &OwnedFd,
        start: u64,
        size: usize,
        offset: u64,
    ) -> Result<Self, Error> {
        let access = ProtFlags::READ | ProtFlags::WRITE;
        let base = unsafe {
            mmap(
                ptr::null_mut(),
                size,
                access,
                MapFlags::SHARED,
                file,
                offset,
            )?
        };
        Ok(Self {
            base: base.cast(),
            size,
            start,
        })
    }

    pub(crate) fn attach(&self, vm: &VmFd) -> Result<(), Error> {
        let region = kvm_userspace_memory_region {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: self.size as u64,
            userspace_addr: self.base as u64,
        };
        unsafe { vm.set_user_memory_region(region) }
            .map_err(|error| Error::Kvm("map guest memory", error))
    }

    pub(crate) fn size(&self) -> u64 {
        self.size as u64
    }

    pub(crate) fn check(&self, address: u64, length: usize) -> Result<(), Error> {
        self.locate(address, length).map(|_| ())
    }

    pub(crate) fn read(&self, address: u64, target: &mut [u8]) -> Result<(), Error> {
        let source = self.locate(address, target.len())?;
        unsafe { ptr::copy_nonoverlapping(source, target.as_mut_ptr(), target.len()) };
        Ok(())
    }

    pub(crate) fn write(&self, address: u64, source: &[u8]) -> Result<(), Error> {
        let target = self.locate(address, source.len())?;
        unsafe { ptr::copy_nonoverlapping(source.as_ptr(), target, source.len()) };
        Ok(())
    }

    pub(crate) fn array<const N: usize>(&self, address: u64) -> Result<[u8; N], Error> {
        let mut bytes = [0u8; N];
        self.read(address, &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn load(&self, address: u64) -> Result<u16, Error> {
        Ok(self.shared(address)?.load(Ordering::Acquire))
    }

    pub(crate) fn store(&self, address: u64, value: u16) -> Result<(), Error> {
        self.shared(address)?.store(value, Ordering::Release);
        Ok(())
    }

    fn shared(&self, address: u64) -> Result<&AtomicU16, Error> {
        let target = self.locate(address, 2)?;
        if !address.is_multiple_of(2) {
            return Err(Error::OutOfRange);
        }
        Ok(unsafe { AtomicU16::from_ptr(target.cast()) })
    }

    fn locate(&self, address: u64, length: usize) -> Result<*mut u8, Error> {
        let start = address
            .checked_sub(self.start)
            .and_then(|start| usize::try_from(start).ok())
            .ok_or(Error::OutOfRange)?;
        match start.checked_add(length) {
            Some(end) if end <= self.size => Ok(unsafe { self.base.add(start) }),
            _ => Err(Error::OutOfRange),
        }
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        let _ = unsafe { munmap(self.base.cast::<c_void>(), self.size) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_stays_inside_the_guest() {
        let memory = GuestMemory::new(4096).unwrap();
        memory.write(4092, &[1, 2, 3, 4]).unwrap();
        assert_eq!(memory.array::<4>(4092).unwrap(), [1, 2, 3, 4]);
        assert!(memory.write(4093, &[0; 4]).is_err());
        assert!(memory.check(u64::MAX, 2).is_err());
        assert!(memory.check(4097, 0).is_err());
        assert!(memory.load(4095).is_err() && memory.load(1).is_err());
    }
}
