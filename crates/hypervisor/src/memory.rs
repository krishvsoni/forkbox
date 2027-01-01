#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::ops::Range;
use std::os::fd::OwnedFd;
use std::ptr;
use std::sync::atomic::{AtomicU16, Ordering};

use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::VmFd;
use rustix::fs::{SeekFrom, seek};
use rustix::io::Errno;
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

    pub(crate) fn copy_on_write(file: &File, size: usize) -> Result<Self, Error> {
        if file.metadata()?.len() != size as u64 {
            return Err(Error::Snapshot("the saved memory has the wrong size"));
        }
        let flags = MapFlags::PRIVATE | MapFlags::NORESERVE;
        let access = ProtFlags::READ | ProtFlags::WRITE;
        let memory = Self::new(size)?;
        for saved in saved_regions(file)? {
            let (offset, length) = (saved.start, (saved.end - saved.start) as usize);
            let target = memory.locate(offset, length)?;
            unsafe {
                mmap(
                    target.cast(),
                    length,
                    access,
                    flags | MapFlags::FIXED,
                    file,
                    offset,
                )?
            };
        }
        unsafe { madvise(memory.base.cast(), size, Advice::LinuxDontDump)? };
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

fn saved_regions(file: &File) -> Result<Vec<Range<u64>>, Error> {
    let mut regions = Vec::new();
    let mut position = 0;
    loop {
        let start = match seek(file, SeekFrom::Data(position)) {
            Ok(start) => start,
            Err(Errno::NXIO) => return Ok(regions),
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        position = seek(file, SeekFrom::Hole(start)).map_err(std::io::Error::from)?;
        regions.push(start..position);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{FileExt, MetadataExt};

    use super::*;

    #[test]
    fn a_clone_never_changes_the_saved_memory() {
        let flags = rustix::fs::MemfdFlags::CLOEXEC;
        let file = File::from(rustix::fs::memfd_create("memory", flags).unwrap());
        file.write_all_at(&[7; 8192], 0).unwrap();
        let first = GuestMemory::copy_on_write(&file, 8192).unwrap();
        let second = GuestMemory::copy_on_write(&file, 8192).unwrap();
        first.write(4096, b"tenant").unwrap();
        assert_eq!(first.array::<6>(4096).unwrap(), *b"tenant");
        assert_eq!(second.array::<6>(4096).unwrap(), [7; 6]);
        let mut saved = [0; 8192];
        file.read_exact_at(&mut saved, 0).unwrap();
        assert_eq!(saved, [7; 8192]);
        assert!(GuestMemory::copy_on_write(&file, 16384).is_err());
    }

    #[test]
    fn a_clone_never_makes_the_saved_memory_grow() {
        const SIZE: u64 = 1 << 20;
        let flags = rustix::fs::MemfdFlags::CLOEXEC;
        let file = File::from(rustix::fs::memfd_create("memory", flags).unwrap());
        file.set_len(SIZE).unwrap();
        file.write_all_at(&[7; 4096], 65536).unwrap();
        let before = file.metadata().unwrap().blocks();
        let clone = GuestMemory::copy_on_write(&file, SIZE as usize).unwrap();
        for address in (0..SIZE).step_by(4096) {
            let expected = if address == 65536 { 7 } else { 0 };
            assert_eq!(clone.array::<1>(address).unwrap(), [expected]);
            clone.write(address, b"tenant").unwrap();
        }
        assert_eq!(file.metadata().unwrap().blocks(), before);
    }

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
