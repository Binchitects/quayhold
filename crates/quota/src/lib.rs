//! Storage limits for network drives. Loaded into smbd with LD_PRELOAD: a write that would take a
//! limited folder past its limit fails with "disk quota exceeded", which clients show as a full disk.
//! Deleting and renaming are untouched, so people can always make room.
//!
//! The API measures the folders and publishes /state/usage.json; between two measurements this
//! library counts what its own process adds and frees, which matters for a drive that stays
//! connected for hours.
#![allow(clippy::missing_safety_doc)]
use libc::{c_int, c_uint, c_void, iovec, off64_t, size_t, ssize_t};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

const USAGE: &str = "/state/usage.json";

struct Folder {
    prefix: Vec<u8>,
    limit: u64,
    used: u64,
}

struct Cache {
    /// smbd forks a process per connection; a copy inherited from the parent is read again.
    pid: libc::pid_t,
    modified: Option<SystemTime>,
    folders: Vec<Folder>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache { pid: 0, modified: None, folders: Vec::new() });

fn refresh(c: &mut Cache) {
    let pid = unsafe { libc::getpid() };
    let modified = std::fs::metadata(USAGE).and_then(|m| m.modified()).ok();
    if pid == c.pid && modified == c.modified {
        return;
    }
    c.pid = pid;
    c.modified = modified;
    let v: serde_json::Value = std::fs::read(USAGE).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    c.folders = v["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let limit = f["limit"].as_u64().filter(|l| *l > 0 && f["enforce"].as_bool() == Some(true))?;
            let used = f["used"].as_u64().unwrap_or(0);
            Some(Folder { prefix: format!("/data/{}/", f["path"].as_str()?).into_bytes(), limit, used })
        })
        .collect();
}

/// Whether the file behind `fd` may grow so that it ends at `end`. Books the growth if so.
unsafe fn allow(fd: c_int, end: u64) -> bool {
    let saved = *libc::__errno_location();
    let ok = check(fd, end);
    *libc::__errno_location() = if ok { saved } else { libc::EDQUOT };
    ok
}

unsafe fn check(fd: c_int, end: u64) -> bool {
    let Ok(mut cache) = CACHE.lock() else { return true };
    refresh(&mut cache);
    if cache.folders.is_empty() {
        return true;
    }
    let mut st: libc::stat64 = std::mem::zeroed();
    if libc::fstat64(fd, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return true;
    }
    let growth = end.saturating_sub(st.st_size as u64);
    if growth == 0 {
        return true;
    }
    let mut buf = [0u8; 4096];
    let Some(path) = path_of(fd, &mut buf) else { return true };
    // Every limit on the way down applies: a shared folder inside a limited home counts twice.
    if cache.folders.iter().any(|f| path.starts_with(&f.prefix) && f.used.saturating_add(growth) > f.limit) {
        return false;
    }
    for f in cache.folders.iter_mut().filter(|f| path.starts_with(&f.prefix)) {
        f.used = f.used.saturating_add(growth);
    }
    true
}

unsafe fn path_of(fd: c_int, buf: &mut [u8; 4096]) -> Option<&[u8]> {
    let link = format!("/proc/self/fd/{fd}\0");
    let n = libc::readlink(link.as_ptr().cast(), buf.as_mut_ptr().cast(), buf.len());
    (n > 0).then(|| &buf[..n as usize])
}

/// Gives back the room of bytes that were removed from `path`.
fn release(path: &[u8], freed: u64) {
    let Ok(mut cache) = CACHE.lock() else { return };
    for f in cache.folders.iter_mut().filter(|f| path.starts_with(&f.prefix)) {
        f.used = f.used.saturating_sub(freed);
    }
}

/// Truncates through `real`, returning the freed room when the file got shorter.
unsafe fn shorten(fd: c_int, len: off64_t, real: impl FnOnce() -> c_int) -> c_int {
    let mut st: libc::stat64 = std::mem::zeroed();
    let known = libc::fstat64(fd, &mut st) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG;
    let done = real();
    if done == 0 && known && len >= 0 && st.st_size > len {
        let saved = *libc::__errno_location();
        let mut buf = [0u8; 4096];
        if let Some(path) = path_of(fd, &mut buf) {
            release(path, (st.st_size - len) as u64);
        }
        *libc::__errno_location() = saved;
    }
    done
}

/// Deleting a file makes room at once.
#[no_mangle]
pub unsafe extern "C" fn unlinkat(dir: c_int, name: *const libc::c_char, flags: c_int) -> c_int {
    static REAL: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
    let mut real = REAL.load(Ordering::Relaxed);
    if real.is_null() {
        real = libc::dlsym(libc::RTLD_NEXT, c"unlinkat".as_ptr());
        REAL.store(real, Ordering::Relaxed);
    }
    if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        return -1;
    }
    let real: unsafe extern "C" fn(c_int, *const libc::c_char, c_int) -> c_int = std::mem::transmute(real);
    let saved = *libc::__errno_location();
    let mut st: libc::stat64 = std::mem::zeroed();
    let gone = (libc::fstatat64(dir, name, &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG && st.st_nlink == 1)
        .then(|| {
            let mut buf = [0u8; 4096];
            let mut full = if dir == libc::AT_FDCWD { std::env::current_dir().ok()?.into_os_string().into_encoded_bytes() } else { path_of(dir, &mut buf)?.to_vec() };
            let name = std::ffi::CStr::from_ptr(name).to_bytes();
            if name.starts_with(b"/") {
                full.clear();
            } else {
                full.push(b'/');
            }
            full.extend_from_slice(name);
            Some(full)
        })
        .flatten();
    *libc::__errno_location() = saved;
    let done = real(dir, name, flags);
    if done == 0 {
        if let Some(path) = gone {
            let saved = *libc::__errno_location();
            release(&path, st.st_size as u64);
            *libc::__errno_location() = saved;
        }
    }
    done
}

/// Defines a libc function of the same name that asks `$end` for the new end of the file first.
macro_rules! guard {
    ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty, fd $fd:ident, end $end:expr) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name($($arg: $ty),*) -> $ret {
            static REAL: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
            let mut real = REAL.load(Ordering::Relaxed);
            if real.is_null() {
                real = libc::dlsym(libc::RTLD_NEXT, concat!(stringify!($name), "\0").as_ptr().cast());
                REAL.store(real, Ordering::Relaxed);
            }
            if real.is_null() {
                *libc::__errno_location() = libc::ENOSYS;
                return -1;
            }
            if let Some(end) = $end {
                if !allow($fd, end) {
                    return -1;
                }
            }
            let real: unsafe extern "C" fn($($ty),*) -> $ret = std::mem::transmute(real);
            real($($arg),*)
        }
    };
}

macro_rules! guard_truncate {
    ($name:ident) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(fd: c_int, len: off64_t) -> c_int {
            static REAL: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
            let mut real = REAL.load(Ordering::Relaxed);
            if real.is_null() {
                real = libc::dlsym(libc::RTLD_NEXT, concat!(stringify!($name), "\0").as_ptr().cast());
                REAL.store(real, Ordering::Relaxed);
            }
            if real.is_null() {
                *libc::__errno_location() = libc::ENOSYS;
                return -1;
            }
            if past(len, 0).is_some_and(|end| !allow(fd, end)) {
                return -1;
            }
            let real: unsafe extern "C" fn(c_int, off64_t) -> c_int = std::mem::transmute(real);
            shorten(fd, len, || real(fd, len))
        }
    };
}

unsafe fn position(fd: c_int, len: u64) -> Option<u64> {
    let at = libc::lseek64(fd, 0, libc::SEEK_CUR);
    (at >= 0).then(|| at as u64 + len)
}

unsafe fn total(iov: *const iovec, n: c_int) -> u64 {
    (0..n.max(0) as usize).map(|i| (*iov.add(i)).iov_len as u64).sum()
}

fn past(off: off64_t, len: u64) -> Option<u64> {
    (off >= 0).then(|| off as u64 + len)
}

guard!(write(fd: c_int, buf: *const c_void, n: size_t) -> ssize_t, fd fd, end position(fd, n as u64));
guard!(pwrite(fd: c_int, buf: *const c_void, n: size_t, off: off64_t) -> ssize_t, fd fd, end past(off, n as u64));
guard!(pwrite64(fd: c_int, buf: *const c_void, n: size_t, off: off64_t) -> ssize_t, fd fd, end past(off, n as u64));
guard!(pwritev(fd: c_int, iov: *const iovec, cnt: c_int, off: off64_t) -> ssize_t, fd fd, end past(off, total(iov, cnt)));
guard!(pwritev64(fd: c_int, iov: *const iovec, cnt: c_int, off: off64_t) -> ssize_t, fd fd, end past(off, total(iov, cnt)));
guard!(pwritev2(fd: c_int, iov: *const iovec, cnt: c_int, off: off64_t, flags: c_int) -> ssize_t, fd fd, end past(off, total(iov, cnt)));
guard!(pwritev64v2(fd: c_int, iov: *const iovec, cnt: c_int, off: off64_t, flags: c_int) -> ssize_t, fd fd, end past(off, total(iov, cnt)));
guard_truncate!(ftruncate);
guard_truncate!(ftruncate64);
guard!(fallocate(fd: c_int, mode: c_int, off: off64_t, len: off64_t) -> c_int, fd fd, end (mode & libc::FALLOC_FL_KEEP_SIZE == 0).then_some(()).and_then(|_| past(off, len.max(0) as u64)));
guard!(fallocate64(fd: c_int, mode: c_int, off: off64_t, len: off64_t) -> c_int, fd fd, end (mode & libc::FALLOC_FL_KEEP_SIZE == 0).then_some(()).and_then(|_| past(off, len.max(0) as u64)));
guard!(copy_file_range(fd_in: c_int, off_in: *mut off64_t, fd_out: c_int, off_out: *mut off64_t, n: size_t, flags: c_uint) -> ssize_t, fd fd_out,
    end if off_out.is_null() { position(fd_out, n as u64) } else { past(*off_out, n as u64) });

/// posix_fallocate reports its error as the return value rather than through errno.
macro_rules! guard_posix {
    ($name:ident) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(fd: c_int, off: off64_t, len: off64_t) -> c_int {
            static REAL: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
            let mut real = REAL.load(Ordering::Relaxed);
            if real.is_null() {
                real = libc::dlsym(libc::RTLD_NEXT, concat!(stringify!($name), "\0").as_ptr().cast());
                REAL.store(real, Ordering::Relaxed);
            }
            if real.is_null() {
                return libc::ENOSYS;
            }
            if past(off, len.max(0) as u64).is_some_and(|end| !allow(fd, end)) {
                return libc::EDQUOT;
            }
            let real: unsafe extern "C" fn(c_int, off64_t, off64_t) -> c_int = std::mem::transmute(real);
            real(fd, off, len)
        }
    };
}

guard_posix!(posix_fallocate);
guard_posix!(posix_fallocate64);
