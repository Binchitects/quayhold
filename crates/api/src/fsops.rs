//! File access with the signed-in user's kernel credentials, so POSIX ACLs are enforced
//! by the kernel exactly as they are for SMB.
use crate::{Error, Res};
use cap_std::fs::{Dir, OpenOptions};
use std::os::unix::fs::fchown;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Creds {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// Runs `f` on a dedicated thread that has taken on the user's filesystem identity.
/// Raw syscalls change only the calling thread (the libc wrappers change the whole process).
pub async fn run_as<T: Send + 'static>(creds: Creds, f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        // SAFETY: the pointer and length describe a live slice; the other calls take integers.
        let ok = unsafe {
            if libc::syscall(libc::SYS_setgroups, creds.groups.len(), creds.groups.as_ptr()) != 0 {
                false
            } else {
                libc::syscall(libc::SYS_setfsgid, creds.gid);
                libc::syscall(libc::SYS_setfsuid, creds.uid);
                // setfsuid reports no errors; a second call returns the current value.
                libc::syscall(libc::SYS_setfsuid, -1i32) as u32 == creds.uid
                    && libc::syscall(libc::SYS_setfsgid, -1i32) as u32 == creds.gid
            }
        };
        let result = if ok { f() } else { Err(Error::forbidden()) };
        let _ = tx.send(result);
    })?;
    rx.await.map_err(|_| Error::bad("The file operation failed."))?
}

/// Validates a path relative to the data directory and splits it.
pub fn parts(path: &str) -> Res<Vec<&str>> {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let ok = matches!(parts.first(), Some(&"homes") | Some(&"groups") | Some(&"shares"))
        && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != ".." && !p.contains('\0') && p.len() <= 255);
    if ok {
        Ok(parts)
    } else {
        Err(Error::bad("Invalid path."))
    }
}

pub fn valid_entry_name(name: &str) -> Res<&str> {
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 || name.contains(['/', '\\', '\0']) || name.chars().any(char::is_control) {
        return Err(Error::bad("Invalid file name."));
    }
    Ok(name)
}

/// cap-std confines every lookup beneath the data directory, symlinks included.
fn root(data: &Path) -> std::io::Result<Dir> {
    Dir::open_ambient_dir(data, cap_std::ambient_authority())
}

pub struct Item {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: i64,
    pub uid: u32,
}

pub enum Node {
    Dir(Vec<Item>),
    File(std::fs::File, u64),
}

pub fn open(data: &Path, path: &str) -> Res<Node> {
    let path = parts(path)?.join("/");
    let root = root(data)?;
    let meta = root.metadata(&path)?;
    if meta.is_file() {
        let file = root.open(&path)?.into_std();
        return Ok(Node::File(file, meta.len()));
    }
    if !meta.is_dir() {
        return Err(Error::forbidden());
    }
    let dir = root.open_dir(&path)?;
    let mut items = Vec::new();
    for entry in dir.entries()? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        // Hide what the user cannot read, matching "hide unreadable" over SMB.
        let readable = rustix::fs::accessat(&dir, name.as_str(), rustix::fs::Access::READ_OK, rustix::fs::AtFlags::EACCESS);
        if readable.is_err() {
            continue;
        }
        let Ok(meta) = dir.metadata(&name) else { continue };
        use cap_std::fs::MetadataExt;
        items.push(Item { name, is_dir: meta.is_dir(), size: meta.len(), modified: meta.mtime(), uid: meta.uid() });
    }
    items.sort_by(|a, b| (!a.is_dir, a.name.to_lowercase()).cmp(&(!b.is_dir, b.name.to_lowercase())));
    Ok(Node::Dir(items))
}

/// Entries directly in homes/ or groups/ are managed from the admin panel only.
fn child_path(path: &str) -> Res<String> {
    let p = parts(path)?;
    if p.len() < 3 {
        return Err(Error::bad("This folder is managed by the administrator."));
    }
    Ok(p.join("/"))
}

fn inside(path: &str) -> Res<String> {
    let p = parts(path)?;
    if p.len() < 2 {
        return Err(Error::bad("Choose a folder first."));
    }
    Ok(p.join("/"))
}

/// Who owns the top-level folder that new items belong to (mirrors Samba "inherit owner").
fn top_owner(root: &Dir, path: &str) -> std::io::Result<u32> {
    use cap_std::fs::MetadataExt;
    let top: PathBuf = Path::new(path).components().take(2).collect();
    Ok(root.metadata(top)?.uid())
}

pub fn mkdir(data: &Path, parent: &str, name: &str) -> Res<(std::fs::File, u32)> {
    let path = format!("{}/{}", inside(parent)?, valid_entry_name(name)?);
    let root = root(data)?;
    root.create_dir(&path)?;
    let owner = top_owner(&root, &path)?;
    // A read-only open, not `open_dir`: that yields an O_PATH handle, which cannot be chowned.
    Ok((root.open(&path)?.into_std(), owner))
}

pub fn create(data: &Path, parent: &str, name: &str) -> Res<(std::fs::File, u32, bool)> {
    let path = format!("{}/{}", inside(parent)?, valid_entry_name(name)?);
    let root = root(data)?;
    let owner = top_owner(&root, &path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    match root.open_with(&path, &options) {
        Ok(f) => Ok((f.into_std(), owner, true)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            options.create_new(false).truncate(true);
            Ok((root.open_with(&path, &options)?.into_std(), owner, false))
        }
        Err(e) => Err(e.into()),
    }
}

/// Refuses, without changing anything, when `create` would not be allowed. Must run as the user.
pub fn may_create(data: &Path, parent: &str, name: &str) -> Res<()> {
    let parent = inside(parent)?;
    let path = format!("{parent}/{}", valid_entry_name(name)?);
    let root = root(data)?;
    match root.open_with(&path, OpenOptions::new().write(true)) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let need = rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK;
            rustix::fs::accessat(&root, parent.as_str(), need, rustix::fs::AtFlags::EACCESS).map_err(std::io::Error::from)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// The size of the file an upload would replace; 0 when it is new.
pub fn size_of(data: &Path, parent: &str, name: &str) -> Res<u64> {
    let path = format!("{}/{}", inside(parent)?, valid_entry_name(name)?);
    Ok(root(data)?.metadata(&path).map_or(0, |m| m.len()))
}

/// Must run as root (outside `run_as`): hands a freshly created item to the folder owner.
pub fn give_to(file: &std::fs::File, owner: u32) -> Res<()> {
    fchown(file, Some(owner), None)?;
    Ok(())
}

pub fn rename(data: &Path, path: &str, name: &str) -> Res<()> {
    let path = child_path(path)?;
    let name = valid_entry_name(name)?;
    let root = root(data)?;
    let target = Path::new(&path).with_file_name(name);
    if root.symlink_metadata(&target).is_ok() {
        return Err(Error::bad("Something with that name already exists."));
    }
    root.rename(&path, &root, target)?;
    Ok(())
}

pub fn delete(data: &Path, path: &str) -> Res<()> {
    let path = child_path(path)?;
    let root = root(data)?;
    if root.symlink_metadata(&path)?.is_dir() {
        root.remove_dir_all(&path)?;
    } else {
        root.remove_file(&path)?;
    }
    Ok(())
}
