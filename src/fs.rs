//! A WebDAV filesystem that is confined to one directory by the kernel.
//!
//! All access goes through a `cap_std::fs::Dir` handle. On Linux, cap-std
//! resolves every path with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`
//! (or an equivalent component-by-component walk with `O_NOFOLLOW` on old
//! kernels). Absolute paths, `..` that climbs above the root, symlinks that
//! point outside the root and `/proc` magic links all fail with an error,
//! no matter what the request path or the files on disk look like. There is
//! no string-based "starts_with(root)" check that could be fooled.
//!
//! On top of that, request paths are already normalized by dav-server (which
//! refuses `..` above `/`, NUL bytes and non-ASCII raw bytes), and every
//! relative path is checked again here to consist of plain names only.

use std::ffi::OsStr;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::{Buf, Bytes};
use cap_std::fs::{Dir, OpenOptions as CapOpenOptions, OpenOptionsExt};
use dav_server::davpath::DavPath;
use dav_server::fs::{
    DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsResult, FsStream,
    OpenOptions, ReadDirMeta,
};
use futures_util::stream;
use rustix::io::Errno;

use crate::auth::log_safe;

const O_NONBLOCK: i32 = rustix::fs::OFlags::NONBLOCK.bits() as i32;
/// Uploads are written to a hidden temporary file next to the target and
/// renamed over it only once they are complete.
const UPLOAD_PREFIX: &str = ".safedav-upload-";
const MAX_READ_CHUNK: usize = 1024 * 1024;

#[derive(Clone)]
pub struct ConfinedFs {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    root: Dir,
    root_path: PathBuf,
    max_file_size: Option<u64>,
}

impl ConfinedFs {
    pub fn new(root: &Path, max_file_size: Option<u64>) -> io::Result<Box<ConfinedFs>> {
        let dir = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        Ok(Box::new(ConfinedFs {
            inner: Arc::new(Inner {
                root: dir,
                root_path: root.to_path_buf(),
                max_file_size,
            }),
        }))
    }

    /// Create, write and remove a hidden file and directory in the root, to
    /// find out at startup whether the share is actually writable.
    pub fn check_writable(&self) -> Result<(), String> {
        let root = &self.inner.root;
        let name = temp_name(Path::new("selftest")).map_err(|_| "getrandom failed".to_string())?;
        let res = (|| -> io::Result<()> {
            let mut o = CapOpenOptions::new();
            o.write(true).create_new(true);
            let mut f = root.open_with(&name, &o)?;
            f.write_all(b"safedav write test")?;
            drop(f);
            root.remove_file(&name)?;
            root.create_dir(&name)?;
            root.remove_dir(&name)?;
            Ok(())
        })();
        res.map_err(|e| {
            let _ = root.remove_file(&name);
            let _ = root.remove_dir(&name);
            let hint = problem_hint(&e, &self.inner.root_path).unwrap_or_default();
            format!(
                "the share {} is NOT writable ({e}); uploads, new folders and deletes will fail with 403. {hint}",
                self.inner.root_path.display()
            )
        })
    }
}

/// A short explanation and fix for errors that point at a server-side problem
/// rather than at a client mistake. None for ordinary errors (not found, exists, ...).
pub fn problem_hint(e: &io::Error, root: &Path) -> Option<String> {
    let r = root.display();
    match Errno::from_io_error(e) {
        Some(Errno::ROFS) => Some(format!(
            "The file system is read-only for this service. Under systemd, allow writes with \
             `sudo systemctl edit safedav` and add  [Service] ReadWritePaths={r}  and  \
             NoExecPaths={r}, then `sudo systemctl restart safedav`. Otherwise check how \
             the file system is mounted."
        )),
        Some(Errno::ACCESS) | Some(Errno::PERM) => Some(format!(
            "The service user lacks permission. Check owner and mode of the files in {r}, \
             e.g. `sudo chown -R safedav:safedav {r}`."
        )),
        Some(Errno::NOSPC) => Some("The disk is full.".into()),
        Some(Errno::DQUOT) => Some("The disk quota of the service user is used up.".into()),
        Some(Errno::XDEV) => Some(
            "Blocked: the path leads outside the share (symlink) or across a mount point.".into(),
        ),
        None if e.kind() == io::ErrorKind::PermissionDenied => {
            Some("Blocked: the path leads outside the share.".into())
        }
        _ => None,
    }
}

impl Inner {
    /// Map an I/O error to a WebDAV error. Errors caused by the server's
    /// environment are logged with the reason and a fix, because the client
    /// only ever sees a bare status code such as 403.
    fn report(&self, op: &str, path: &Path, e: io::Error) -> FsError {
        let shown = if is_root(path) {
            "/".to_string()
        } else {
            format!("/{}", log_safe(&path.to_string_lossy(), 256))
        };
        if let Some(hint) = problem_hint(&e, &self.root_path) {
            tracing::warn!(path = %shown, "{op} refused: {e}. {hint}");
        } else if map_err_ref(&e) == FsError::GeneralFailure {
            tracing::warn!(path = %shown, "{op} failed: {e}");
        }
        map_err(e)
    }

    fn err<'a>(&'a self, op: &'a str, path: &'a Path) -> impl FnOnce(io::Error) -> FsError + 'a {
        move |e| self.report(op, path, e)
    }
}

fn map_err(e: io::Error) -> FsError {
    map_err_ref(&e)
}

fn map_err_ref(e: &io::Error) -> FsError {
    if let Some(errno) = Errno::from_io_error(e) {
        return match errno {
            Errno::NOENT => FsError::NotFound,
            Errno::ACCESS | Errno::PERM => FsError::Forbidden,
            Errno::EXIST | Errno::NOTEMPTY => FsError::Exists,
            Errno::NOSPC | Errno::DQUOT | Errno::MLINK => FsError::InsufficientStorage,
            Errno::FBIG => FsError::TooLarge,
            Errno::LOOP => FsError::LoopDetected,
            Errno::NAMETOOLONG => FsError::PathTooLong,
            Errno::NOTDIR | Errno::ISDIR | Errno::ROFS => FsError::Forbidden,
            Errno::XDEV => FsError::Forbidden,
            Errno::NOSYS | Errno::OPNOTSUPP => FsError::NotImplemented,
            _ => FsError::GeneralFailure,
        };
    }
    match e.kind() {
        io::ErrorKind::NotFound => FsError::NotFound,
        // cap-std reports attempts to leave the root as PermissionDenied.
        io::ErrorKind::PermissionDenied => FsError::Forbidden,
        io::ErrorKind::AlreadyExists => FsError::Exists,
        _ => FsError::GeneralFailure,
    }
}

/// Convert a request path into a path relative to the root that consists only
/// of plain file names. The root itself becomes ".".
fn rel(path: &DavPath) -> FsResult<PathBuf> {
    let p = path.as_rel_ospath();
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(name) => {
                let b = name.as_bytes();
                if b.is_empty()
                    || b.contains(&0)
                    || b.contains(&b'/')
                    || b.starts_with(UPLOAD_PREFIX.as_bytes())
                {
                    return Err(FsError::Forbidden);
                }
                out.push(name);
            }
            // DavPath never yields these; refuse them anyway.
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::Forbidden);
            }
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Ok(out)
}

fn is_root(p: &Path) -> bool {
    p == Path::new(".")
}

/// Run blocking filesystem work off the async runtime.
fn blocking<T, F>(f: F) -> FsFuture<'static, T>
where
    T: Send + 'static,
    F: FnOnce() -> FsResult<T> + Send + 'static,
{
    Box::pin(async move {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|_| FsError::GeneralFailure)?
    })
}

#[derive(Debug, Clone)]
struct Meta {
    len: u64,
    modified: Option<SystemTime>,
    accessed: Option<SystemTime>,
    created: Option<SystemTime>,
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
}

impl Meta {
    fn from_cap(m: &cap_std::fs::Metadata) -> Meta {
        Meta {
            len: m.len(),
            modified: m.modified().ok().map(|t| t.into_std()),
            accessed: m.accessed().ok().map(|t| t.into_std()),
            created: m.created().ok().map(|t| t.into_std()),
            is_dir: m.is_dir(),
            is_file: m.is_file(),
            is_symlink: m.is_symlink(),
        }
    }

    fn from_std(m: &std::fs::Metadata) -> Meta {
        Meta {
            len: m.len(),
            modified: m.modified().ok(),
            accessed: m.accessed().ok(),
            created: m.created().ok(),
            is_dir: m.is_dir(),
            is_file: m.is_file(),
            is_symlink: m.is_symlink(),
        }
    }
}

impl DavMetaData for Meta {
    fn len(&self) -> u64 {
        self.len
    }
    fn modified(&self) -> FsResult<SystemTime> {
        self.modified.ok_or(FsError::NotImplemented)
    }
    fn accessed(&self) -> FsResult<SystemTime> {
        self.accessed.ok_or(FsError::NotImplemented)
    }
    fn created(&self) -> FsResult<SystemTime> {
        self.created.ok_or(FsError::NotImplemented)
    }
    fn is_dir(&self) -> bool {
        self.is_dir
    }
    fn is_file(&self) -> bool {
        self.is_file
    }
    fn is_symlink(&self) -> bool {
        self.is_symlink
    }
}

struct Entry {
    name: Vec<u8>,
    meta: Meta,
}

impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.name.clone()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let m: Box<dyn DavMetaData> = Box::new(self.meta.clone());
        Box::pin(async move { Ok(m) })
    }
}

#[derive(Debug)]
struct ConfinedFile {
    inner: Arc<Inner>,
    path: PathBuf,
    file: Arc<std::fs::File>,
    pos: u64,
    max: Option<u64>,
    pending: Option<PendingUpload>,
}

/// A full-file upload that has not been committed yet. Dropping it without
/// commit (client went away, size limit hit, I/O error) removes the temp
/// file, so the previous version of the target stays untouched.
#[derive(Debug)]
struct PendingUpload {
    inner: Arc<Inner>,
    tmp: PathBuf,
    target: PathBuf,
    committed: bool,
}

impl Drop for PendingUpload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.inner.root.remove_file(&self.tmp);
        }
    }
}

fn temp_name(target: &Path) -> FsResult<PathBuf> {
    let mut rnd = [0u8; 12];
    getrandom::fill(&mut rnd).map_err(|_| FsError::GeneralFailure)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    Ok(target.with_file_name(format!("{UPLOAD_PREFIX}{hex}")))
}

impl ConfinedFile {
    fn check_size(&self, add: usize) -> FsResult<()> {
        match self.max {
            Some(max) if self.pos.saturating_add(add as u64) > max => Err(FsError::TooLarge),
            _ => Ok(()),
        }
    }
}

impl DavFile for ConfinedFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let f = self.file.clone();
        blocking(move || {
            let m = f.metadata().map_err(map_err)?;
            Ok(Box::new(Meta::from_std(&m)) as Box<dyn DavMetaData>)
        })
    }

    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let mut v = Vec::with_capacity(buf.remaining());
        while buf.has_remaining() {
            let chunk = buf.chunk();
            v.extend_from_slice(chunk);
            let n = chunk.len();
            buf.advance(n);
        }
        self.write_bytes(Bytes::from(v))
    }

    fn write_bytes(&mut self, buf: Bytes) -> FsFuture<'_, ()> {
        Box::pin(async move {
            self.check_size(buf.len())?;
            let (f, inner, path) = (self.file.clone(), self.inner.clone(), self.path.clone());
            let n = buf.len() as u64;
            blocking(move || (&*f).write_all(&buf).map_err(inner.err("write", &path))).await?;
            self.pos += n;
            Ok(())
        })
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async move {
            let f = self.file.clone();
            let count = count.min(MAX_READ_CHUNK);
            let data = blocking(move || {
                let mut buf = vec![0u8; count];
                let mut filled = 0;
                while filled < count {
                    match (&*f).read(&mut buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(map_err(e)),
                    }
                }
                buf.truncate(filled);
                Ok(Bytes::from(buf))
            })
            .await?;
            self.pos += data.len() as u64;
            Ok(data)
        })
    }

    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        Box::pin(async move {
            let f = self.file.clone();
            let new = blocking(move || (&*f).seek(pos).map_err(map_err)).await?;
            self.pos = new;
            Ok(new)
        })
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        let f = self.file.clone();
        Box::pin(async move {
            // Make a finished upload durable before the client is told it succeeded.
            let (inner, path) = (self.inner.clone(), self.path.clone());
            blocking(move || f.sync_data().map_err(inner.err("sync", &path))).await?;
            if let Some(up) = self.pending.as_mut()
                && !up.committed
            {
                let (inner, tmp, target) = (up.inner.clone(), up.tmp.clone(), up.target.clone());
                blocking(move || {
                    inner
                        .root
                        .rename(&tmp, &inner.root, &target)
                        .map_err(inner.err("save upload", &target))
                })
                .await?;
                up.committed = true;
            }
            Ok(())
        })
    }
}

impl DavFileSystem for ConfinedFs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            if is_root(&p) {
                return Err(FsError::Forbidden);
            }
            if let (Some(max), Some(size)) = (inner.max_file_size, options.size)
                && size > max
            {
                return Err(FsError::TooLarge);
            }
            // A whole-file write (PUT without range) goes to a temp file first.
            if options.write && options.truncate && !options.append {
                match inner.root.symlink_metadata(&p) {
                    Ok(m) if !m.is_file() => return Err(FsError::Forbidden),
                    Ok(_) if options.create_new => return Err(FsError::Exists),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if !options.create && !options.create_new {
                            return Err(FsError::NotFound);
                        }
                    }
                    Err(e) => return Err(inner.report("upload", &p, e)),
                    Ok(_) => {}
                }
                let tmp = temp_name(&p)?;
                let mut o = CapOpenOptions::new();
                o.read(options.read).write(true).create_new(true);
                let file = inner
                    .root
                    .open_with(&tmp, &o)
                    .map_err(inner.err("upload", &p))?;
                let pending = PendingUpload {
                    inner: inner.clone(),
                    tmp,
                    target: p.clone(),
                    committed: false,
                };
                return Ok(Box::new(ConfinedFile {
                    inner: inner.clone(),
                    path: p,
                    file: Arc::new(file.into_std()),
                    pos: 0,
                    max: inner.max_file_size,
                    pending: Some(pending),
                }) as Box<dyn DavFile>);
            }

            let mut o = CapOpenOptions::new();
            o.read(options.read)
                .write(options.write)
                .append(options.append)
                .truncate(options.truncate)
                .create(options.create)
                .create_new(options.create_new)
                // Never block on a FIFO or device node that somebody placed in the tree.
                .custom_flags(O_NONBLOCK);
            let op = if options.write { "write" } else { "open" };
            let file = inner.root.open_with(&p, &o).map_err(inner.err(op, &p))?;
            let file = file.into_std();
            let m = file.metadata().map_err(map_err)?;
            if !m.is_file() {
                return Err(FsError::Forbidden);
            }
            Ok(Box::new(ConfinedFile {
                inner: inner.clone(),
                path: p,
                file: Arc::new(file),
                pos: 0,
                max: if options.write {
                    inner.max_file_size
                } else {
                    None
                },
                pending: None,
            }) as Box<dyn DavFile>)
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            let rd = inner
                .root
                .read_dir(&p)
                .map_err(inner.err("list folder", &p))?;
            let mut entries: Vec<FsResult<Box<dyn DavDirEntry>>> = Vec::new();
            for ent in rd {
                let Ok(ent) = ent else { continue };
                let name = ent.file_name();
                if name.as_bytes().starts_with(UPLOAD_PREFIX.as_bytes()) {
                    continue;
                }
                let child = p.join(&name);
                let m = match meta {
                    ReadDirMeta::Data => inner.root.metadata(&child),
                    _ => inner.root.symlink_metadata(&child),
                };
                // Entries that cannot be resolved inside the root (e.g. a symlink
                // pointing outside) are simply not listed.
                let Ok(m) = m else { continue };
                entries.push(Ok(Box::new(Entry {
                    name: OsStr::as_bytes(&name).to_vec(),
                    meta: Meta::from_cap(&m),
                })));
            }
            Ok(Box::pin(stream::iter(entries)) as FsStream<Box<dyn DavDirEntry>>)
        })
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            let m = inner.root.metadata(&p).map_err(inner.err("stat", &p))?;
            Ok(Box::new(Meta::from_cap(&m)) as Box<dyn DavMetaData>)
        })
    }

    fn symlink_metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            let m = inner
                .root
                .symlink_metadata(&p)
                .map_err(inner.err("stat", &p))?;
            Ok(Box::new(Meta::from_cap(&m)) as Box<dyn DavMetaData>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            if is_root(&p) {
                return Err(FsError::Exists);
            }
            inner
                .root
                .create_dir(&p)
                .map_err(inner.err("create folder", &p))
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            if is_root(&p) {
                return Err(FsError::Forbidden);
            }
            inner
                .root
                .remove_dir(&p)
                .map_err(inner.err("delete folder", &p))
        })
    }

    fn remove_file<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            if is_root(&p) {
                return Err(FsError::Forbidden);
            }
            inner
                .root
                .remove_file(&p)
                .map_err(inner.err("delete file", &p))
        })
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let ft = rel(from).and_then(|f| Ok((f, rel(to)?)));
        blocking(move || {
            let (f, t) = ft?;
            if is_root(&f) || is_root(&t) {
                return Err(FsError::Forbidden);
            }
            inner
                .root
                .rename(&f, &inner.root, &t)
                .map_err(inner.err("move", &t))
        })
    }

    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let ft = rel(from).and_then(|f| Ok((f, rel(to)?)));
        blocking(move || {
            let (f, t) = ft?;
            if is_root(&f) || is_root(&t) {
                return Err(FsError::Forbidden);
            }
            if !inner
                .root
                .metadata(&f)
                .map_err(inner.err("copy", &f))?
                .is_file()
            {
                return Err(FsError::Forbidden);
            }
            inner
                .root
                .copy(&f, &inner.root, &t)
                .map_err(inner.err("copy", &t))?;
            Ok(())
        })
    }

    fn set_accessed<'a>(&'a self, path: &'a DavPath, tm: SystemTime) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            let f = open_any(&inner.root, &p)?;
            f.set_times(std::fs::FileTimes::new().set_accessed(tm))
                .map_err(inner.err("set time", &p))
        })
    }

    fn set_modified<'a>(&'a self, path: &'a DavPath, tm: SystemTime) -> FsFuture<'a, ()> {
        let inner = self.inner.clone();
        let p = rel(path);
        blocking(move || {
            let p = p?;
            let f = open_any(&inner.root, &p)?;
            f.set_times(std::fs::FileTimes::new().set_modified(tm))
                .map_err(inner.err("set time", &p))
        })
    }

    fn get_quota(&self) -> FsFuture<'_, (u64, Option<u64>)> {
        let inner = self.inner.clone();
        blocking(move || {
            let s = rustix::fs::fstatvfs(&inner.root).map_err(|e| map_err(e.into()))?;
            let used = s.f_blocks.saturating_sub(s.f_bfree) * s.f_frsize;
            let total = used + s.f_bavail * s.f_frsize;
            Ok((used, Some(total)))
        })
    }
}

/// Open a file or directory (read-only) to change its timestamps.
fn open_any(root: &Dir, p: &Path) -> FsResult<std::fs::File> {
    let m = root.metadata(p).map_err(map_err)?;
    if m.is_dir() {
        Ok(root.open_dir(p).map_err(map_err)?.into_std_file())
    } else if m.is_file() {
        let mut o = CapOpenOptions::new();
        o.read(true).custom_flags(O_NONBLOCK);
        Ok(root.open_with(p, &o).map_err(map_err)?.into_std())
    } else {
        Err(FsError::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    fn tmpdir(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("safedav-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("root/sub")).unwrap();
        std::fs::write(base.join("secret.txt"), b"outside").unwrap();
        std::fs::write(base.join("root/sub/inside.txt"), b"inside").unwrap();
        base
    }

    fn dp(s: &str) -> DavPath {
        DavPath::new(s).unwrap()
    }

    #[test]
    fn dav_path_rejects_climbing() {
        assert!(DavPath::new("/../etc/passwd").is_err());
        assert!(DavPath::new("/a/../../etc").is_err());
        assert!(DavPath::new("/%2e%2e/etc").is_err());
        assert!(DavPath::new("/a%00b").is_err());
    }

    #[tokio::test]
    async fn symlinks_cannot_escape() {
        let base = tmpdir("symlink");
        let root = base.join("root");
        std::os::unix::fs::symlink(base.join("secret.txt"), root.join("abs-link")).unwrap();
        std::os::unix::fs::symlink("../secret.txt", root.join("rel-link")).unwrap();
        std::os::unix::fs::symlink("..", root.join("sub/up")).unwrap();
        std::os::unix::fs::symlink("/", root.join("slash")).unwrap();
        std::os::unix::fs::symlink("sub/inside.txt", root.join("ok-link")).unwrap();
        let fs = ConfinedFs::new(&root, None).unwrap();

        for p in [
            "/abs-link",
            "/rel-link",
            "/sub/up/up/secret.txt",
            "/slash/etc/passwd",
        ] {
            assert!(
                fs.open(
                    &dp(p),
                    OpenOptions {
                        read: true,
                        ..Default::default()
                    }
                )
                .await
                .is_err(),
                "{p}"
            );
            assert!(fs.metadata(&dp(p)).await.is_err(), "{p}");
        }
        // Writing through an escaping symlink must fail too.
        let mut w = OpenOptions {
            write: true,
            ..Default::default()
        };
        w.create = true;
        w.truncate = true;
        assert!(fs.open(&dp("/rel-link"), w.clone()).await.is_err());
        assert!(fs.open(&dp("/slash/tmp/x"), w).await.is_err());
        assert_eq!(std::fs::read(base.join("secret.txt")).unwrap(), b"outside");
        // Renaming onto an escaping path fails.
        assert!(
            fs.rename(&dp("/sub/inside.txt"), &dp("/slash/tmp/stolen"))
                .await
                .is_err()
        );
        // An in-tree symlink still works.
        let mut f = fs
            .open(
                &dp("/ok-link"),
                OpenOptions {
                    read: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(&f.read_bytes(100).await.unwrap()[..], b"inside");
        // Escaping links are left out of listings.
        let names: Vec<Vec<u8>> = fs
            .read_dir(&dp("/"), ReadDirMeta::Data)
            .await
            .unwrap()
            .map(|e| e.unwrap().name())
            .collect()
            .await;
        assert!(names.contains(&b"ok-link".to_vec()));
        assert!(!names.contains(&b"abs-link".to_vec()));
        assert!(!names.contains(&b"slash".to_vec()));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn failed_upload_keeps_old_content() {
        let base = tmpdir("atomic");
        let root = base.join("root");
        std::fs::write(root.join("doc.txt"), b"old").unwrap();
        let fs = ConfinedFs::new(&root, Some(5)).unwrap();
        let put = OpenOptions {
            write: true,
            create: true,
            truncate: true,
            ..Default::default()
        };
        {
            let mut f = fs.open(&dp("/doc.txt"), put.clone()).await.unwrap();
            f.write_bytes(Bytes::from_static(b"12345")).await.unwrap();
            assert!(f.write_bytes(Bytes::from_static(b"6")).await.is_err());
            // dropped without flush: aborted upload
        }
        assert_eq!(std::fs::read(root.join("doc.txt")).unwrap(), b"old");
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            2,
            "temp file left behind"
        );
        {
            let mut f = fs.open(&dp("/doc.txt"), put).await.unwrap();
            f.write_bytes(Bytes::from_static(b"new")).await.unwrap();
            f.flush().await.unwrap();
        }
        assert_eq!(std::fs::read(root.join("doc.txt")).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hints_name_the_fix() {
        let root = Path::new("/mnt/share");
        let rofs = io::Error::from_raw_os_error(Errno::ROFS.raw_os_error());
        let h = problem_hint(&rofs, root).unwrap();
        assert!(h.contains("ReadWritePaths=/mnt/share"), "{h}");
        let acces = io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error());
        assert!(problem_hint(&acces, root).unwrap().contains("chown"));
        let noent = io::Error::from_raw_os_error(Errno::NOENT.raw_os_error());
        assert!(problem_hint(&noent, root).is_none());
    }

    #[test]
    fn write_check_detects_unwritable_share() {
        let base = tmpdir("ro");
        let root = base.join("root");
        let fs = ConfinedFs::new(&root, None).unwrap();
        assert!(fs.check_writable().is_ok());
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            1,
            "self-test left files behind"
        );
        if !rustix::process::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555)).unwrap();
            let err = fs.check_writable().unwrap_err();
            assert!(
                err.contains("NOT writable") && err.contains("chown"),
                "{err}"
            );
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn root_cannot_be_removed_and_size_limit_applies() {
        let base = tmpdir("root");
        let fs = ConfinedFs::new(&base.join("root"), Some(10)).unwrap();
        assert!(fs.remove_dir(&dp("/")).await.is_err());
        assert!(fs.rename(&dp("/"), &dp("/x")).await.is_err());
        let mut w = OpenOptions {
            write: true,
            ..Default::default()
        };
        w.create = true;
        let mut f = fs.open(&dp("/big"), w).await.unwrap();
        f.write_bytes(Bytes::from_static(b"0123456789"))
            .await
            .unwrap();
        assert_eq!(
            f.write_bytes(Bytes::from_static(b"!")).await.unwrap_err(),
            FsError::TooLarge
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
