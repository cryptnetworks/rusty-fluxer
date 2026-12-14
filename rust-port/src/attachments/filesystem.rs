// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    AttachmentKind, MAX_FILE_BYTES,
    raster::{self, RasterMetadata},
};
use axum::body::{Body, Bytes};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt::Write as _,
    fs::File as StdFile,
    io::{self, Read, Write},
    ops::Range,
    path::Path,
    sync::Arc,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    task::spawn_blocking,
};

use platform::Directory;

pub(crate) const MAX_OBJECT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_KEYS: usize = 4096;
const MAX_STAGES: usize = 128;
const BUFFER_BYTES: usize = 32 * 1024;
const LOCK_FILE: &str = ".writer.lock";
const DATASET_FILE: &str = ".dataset";
const DATASET_TEMP: &str = ".dataset-new";

struct Store {
    _writer: StdFile,
    objects: Directory,
    staging: Directory,
}

#[derive(Clone)]
pub(crate) struct AttachmentStore(Arc<Store>);

impl AttachmentStore {
    pub(crate) fn open(root: &Path, dataset: &str) -> io::Result<Self> {
        if dataset.is_empty()
            || dataset.len() > 128
            || !dataset
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid attachment dataset identity",
            ));
        }

        let root = Directory::open(root)?;
        let writer = root.open_lock(LOCK_FILE)?;
        writer.try_lock().map_err(io::Error::from)?;
        associate_dataset(&root, dataset)?;

        let objects = root.child("objects")?;
        let staging = root.child("staging")?;
        if root.device() != objects.device() || root.device() != staging.device() {
            return Err(unsafe_path(
                "attachment directories must share the root filesystem",
            ));
        }
        root.sync()?;

        // A previous process's stages cannot belong to any live upload. Inventory and
        // validate the directory before touching entries. Committed objects are separate.
        let stale = staging.names(MAX_STAGES)?;
        for name in &stale {
            validate_key(name)?;
            staging.open_file(name)?;
        }
        for name in &stale {
            staging.remove_file(name)?;
        }
        if !stale.is_empty() {
            staging.sync()?;
        }

        Ok(Self(Arc::new(Store {
            _writer: writer,
            objects,
            staging,
        })))
    }

    pub(crate) async fn begin(&self, max_bytes: u64) -> io::Result<StagedAttachment> {
        if max_bytes == 0 || max_bytes > MAX_OBJECT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid attachment size limit",
            ));
        }
        let store = self.0.clone();
        spawn_blocking(move || {
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).map_err(|error| {
                io::Error::other(format!("could not generate an attachment key: {error}"))
            })?;
            let mut key = String::with_capacity(32);
            for byte in random {
                write!(key, "{byte:02x}").expect("writing to a string cannot fail");
            }
            let mut file = File::from_std(store.staging.create_file(&key)?);
            file.set_max_buf_size(BUFFER_BYTES);
            Ok(StagedAttachment {
                file,
                cleanup: Temporary::new(store, key, Location::Staging),
                size: 0,
                max_bytes,
                digest: Sha256::new(),
                failed: false,
            })
        })
        .await?
    }

    pub(crate) async fn read(
        &self,
        key: &str,
        expected_len: u64,
        expected_sha256: [u8; 32],
        range: Option<Range<u64>>,
    ) -> io::Result<Body> {
        validate_key(key)?;
        if expected_len > MAX_OBJECT_BYTES {
            return Err(corrupt("attachment metadata exceeds the store size limit"));
        }
        let range = range.unwrap_or(0..expected_len);
        if range.start > range.end || range.end > expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid attachment range",
            ));
        }
        let store = self.0.clone();
        let key = key.to_owned();
        let file = spawn_blocking(move || {
            let mut file = store.objects.open_file(&key)?;
            if file.metadata()?.len() != expected_len {
                return Err(corrupt(
                    "attachment length does not match committed metadata",
                ));
            }
            let mut digest = Sha256::new();
            let mut left = expected_len;
            let mut chunk = vec![0_u8; BUFFER_BYTES];
            while left > 0 {
                let count = left.min(BUFFER_BYTES as u64) as usize;
                file.read_exact(&mut chunk[..count])?;
                digest.update(&chunk[..count]);
                left -= count as u64;
            }
            let digest: [u8; 32] = digest.finalize().into();
            if digest != expected_sha256 || file.metadata()?.len() != expected_len {
                return Err(corrupt(
                    "attachment checksum does not match committed metadata",
                ));
            }
            let mut file = File::from_std(file);
            file.set_max_buf_size(BUFFER_BYTES);
            Ok::<_, io::Error>((file, store))
        })
        .await??;
        let (mut file, store) = file;
        file.seek(SeekFrom::Start(range.start)).await?;
        let stream = futures_util::stream::try_unfold(
            (file, range.end - range.start, store),
            |(mut file, left, store)| async move {
                if left == 0 {
                    return Ok::<_, io::Error>(None);
                }
                let count = left.min(BUFFER_BYTES as u64) as usize;
                let mut chunk = vec![0_u8; count];
                file.read_exact(&mut chunk).await?;
                Ok(Some((
                    Bytes::from(chunk),
                    (file, left - count as u64, store),
                )))
            },
        );
        Ok(Body::from_stream(stream))
    }

    pub(crate) async fn keys(&self) -> io::Result<Vec<String>> {
        let store = self.0.clone();
        spawn_blocking(move || store.keys()).await?
    }

    pub(crate) fn verify_inventory(&self, committed: &HashSet<String>) -> io::Result<()> {
        let present = self.0.keys()?.into_iter().collect::<HashSet<_>>();
        if !committed.is_subset(&present) {
            return Err(corrupt("attachment volume is missing committed objects"));
        }
        Ok(())
    }

    pub(crate) async fn remove(&self, key: &str) -> io::Result<()> {
        validate_key(key)?;
        let store = self.0.clone();
        let key = key.to_owned();
        spawn_blocking(move || {
            match store.objects.open_file(&key) {
                Ok(file) => drop(file),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            }
            store.objects.remove_file(&key)?;
            store.objects.sync()
        })
        .await?
    }
}

impl Store {
    fn keys(&self) -> io::Result<Vec<String>> {
        let keys = self.objects.names(MAX_KEYS)?;
        for key in &keys {
            validate_key(key)?;
        }
        Ok(keys)
    }
}

pub(crate) struct StagedAttachment {
    // Close the file before the cleanup guard tries to unlink it.
    file: File,
    cleanup: Temporary,
    size: u64,
    max_bytes: u64,
    digest: Sha256,
    failed: bool,
}

impl StagedAttachment {
    pub(super) async fn inspect_image(
        &mut self,
        kind: AttachmentKind,
    ) -> io::Result<RasterMetadata> {
        if self.failed || self.size == 0 || self.size > MAX_FILE_BYTES {
            return Err(corrupt("cannot inspect an incomplete attachment stage"));
        }
        self.file.flush().await?;
        let store = self.cleanup.store.clone();
        let key = self.cleanup.key.clone();
        let size = self.size;
        spawn_blocking(move || {
            let mut bytes = Vec::with_capacity(size as usize);
            store
                .staging
                .open_file(&key)?
                .take(size + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(corrupt("attachment stage length changed during inspection"));
            }
            raster::inspect(kind, &bytes)
        })
        .await?
    }

    pub(crate) async fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(corrupt("attachment stage is no longer writable"));
        }
        let Some(total) = self
            .size
            .checked_add(chunk.len() as u64)
            .filter(|&size| size <= self.max_bytes)
        else {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "attachment exceeds the upload size limit",
            ));
        };
        // If this future is cancelled after a partial write, the stage cannot be published.
        self.failed = true;
        self.file.write_all(chunk).await?;
        self.digest.update(chunk);
        self.size = total;
        self.failed = false;
        Ok(())
    }

    pub(crate) async fn publish(mut self) -> io::Result<PublishedAttachment> {
        if self.failed {
            return Err(corrupt("cannot publish an incomplete attachment stage"));
        }
        self.file.flush().await?;
        let Self {
            file,
            mut cleanup,
            size,
            digest,
            ..
        } = self;
        let file = file.into_std().await;
        spawn_blocking(move || {
            platform::seal(&file)?;
            file.sync_all()?;
            drop(file);
            let store = cleanup.store.clone();
            store
                .staging
                .publish(&cleanup.key, &store.objects, &cleanup.key)?;
            // Install the rollback guard before any further fallible operation.
            let published = Temporary::new(store.clone(), cleanup.key.clone(), Location::Object);
            store.objects.sync()?;
            cleanup.clear()?;
            store.staging.sync()?;
            Ok(PublishedAttachment {
                cleanup: published,
                size,
                sha256: digest.finalize().into(),
            })
        })
        .await?
    }
}

pub(crate) struct PublishedAttachment {
    cleanup: Temporary,
    size: u64,
    sha256: [u8; 32],
}

impl PublishedAttachment {
    pub(crate) fn key(&self) -> &str {
        &self.cleanup.key
    }

    pub(crate) fn len(&self) -> u64 {
        self.size
    }

    pub(crate) fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Retain the object when the database commit succeeded or its result is ambiguous.
    pub(crate) fn keep(mut self) {
        self.cleanup.armed = false;
    }
}

enum Location {
    Staging,
    Object,
}

struct Temporary {
    store: Arc<Store>,
    key: String,
    location: Location,
    armed: bool,
}

impl Temporary {
    fn new(store: Arc<Store>, key: String, location: Location) -> Self {
        Self {
            store,
            key,
            location,
            armed: true,
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        let dir = match self.location {
            Location::Staging => &self.store.staging,
            Location::Object => &self.store.objects,
        };
        match dir.remove_file(&self.key) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => {
                self.armed = false;
                Ok(())
            }
        }
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.clear();
        }
    }
}

fn associate_dataset(root: &Directory, dataset: &str) -> io::Result<()> {
    match root.open_file(DATASET_FILE) {
        Ok(file) => {
            verify_dataset(file, dataset)?;
            // A Unix crash between publishing the marker and unlinking the temporary
            // name can leave both. Only reconcile a marker belonging to this dataset.
            return match root.open_file(DATASET_TEMP) {
                Ok(pending) => {
                    verify_dataset(pending, dataset)?;
                    root.remove_file(DATASET_TEMP)?;
                    root.sync()
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            };
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let entries = root.names(2)?;
    if entries
        .iter()
        .any(|name| name != LOCK_FILE && name != DATASET_TEMP)
    {
        return Err(unsafe_path(
            "attachment root is unassociated and contains existing data",
        ));
    }
    if entries.iter().any(|name| name == DATASET_TEMP) {
        let pending = root.open_file(DATASET_TEMP)?;
        verify_dataset(pending, dataset)?;
    } else {
        let mut pending = root.create_file(DATASET_TEMP)?;
        pending.write_all(dataset.as_bytes())?;
        platform::seal(&pending)?;
        pending.sync_all()?;
    }
    root.publish(DATASET_TEMP, root, DATASET_FILE)?;
    root.sync()?;
    match root.remove_file(DATASET_TEMP) {
        Ok(()) => root.sync(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn verify_dataset(file: StdFile, dataset: &str) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(129);
    file.take(129).read_to_end(&mut bytes)?;
    if bytes != dataset.as_bytes() {
        return Err(unsafe_path("attachment root belongs to another dataset"));
    }
    Ok(())
}

fn validate_key(key: &str) -> io::Result<()> {
    if key.len() != 32
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid attachment object key",
        ));
    }
    Ok(())
}

fn unsafe_path(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn corrupt(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn inventory_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "attachment inventory exceeded the safe scan limit",
    )
}

#[cfg(test)]
mod tests {
    use super::{AttachmentStore, MAX_OBJECT_BYTES};
    use axum::body::to_bytes;
    use sha2::{Digest, Sha256};
    use std::{fs, io, path::PathBuf};

    struct Scratch {
        base: PathBuf,
        path: PathBuf,
    }

    impl Scratch {
        fn create() -> Self {
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).unwrap();
            let base = std::env::temp_dir().canonicalize().unwrap();
            let path = base.join(format!(
                "rusty-attachment-test-{:032x}",
                u128::from_le_bytes(random)
            ));
            create_dir(&path).unwrap();
            Self { base, path }
        }
    }

    fn create_dir(path: &std::path::Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(path)
        }
        #[cfg(windows)]
        {
            use std::process::{Command, Stdio};

            fs::create_dir(path)?;
            let whoami = Command::new("whoami.exe")
                .args(["/user", "/fo", "csv", "/nh"])
                .output()?;
            let output = String::from_utf8_lossy(&whoami.stdout);
            let sid = output
                .trim_end()
                .rsplit_once(',')
                .map(|(_, sid)| sid.trim_matches('"'))
                .filter(|sid| {
                    sid.starts_with("S-1-")
                        && sid[4..]
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || byte == b'-')
                })
                .filter(|_| whoami.status.success())
                .ok_or_else(|| io::Error::other("could not resolve the test user SID"))?;
            let permission = format!("*{sid}:(OI)(CI)F");
            let status = Command::new("icacls.exe")
                .arg(path)
                .args([
                    "/inheritance:r",
                    "/grant:r",
                    &permission,
                    "*S-1-5-18:(OI)(CI)F",
                ])
                .stdout(Stdio::null())
                .status()?;
            if !status.success() {
                return Err(io::Error::other(
                    "could not make the test directory private",
                ));
            }
            Ok(())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let path = self.path.canonicalize().unwrap();
            assert_eq!(path.parent(), Some(self.base.as_path()));
            assert_eq!(path, self.path);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[tokio::test]
    async fn verifies_committed_checksum_ranges_and_reopens_with_the_same_dataset() {
        let scratch = Scratch::create();
        let store = AttachmentStore::open(&scratch.path, "dataset-one").unwrap();
        assert!(AttachmentStore::open(&scratch.path, "dataset-one").is_err());

        let mut stage = store.begin(64).await.unwrap();
        stage.write(b"hello").await.unwrap();
        stage.write(b" world").await.unwrap();
        let object = stage.publish().await.unwrap();
        let key = object.key().to_owned();
        let len = object.len();
        let digest = object.sha256();
        assert_eq!(key.len(), 32);
        assert_eq!(len, 11);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(b"hello world")));
        object.keep();

        let range = store.read(&key, len, digest, Some(6..11)).await.unwrap();
        drop(store);
        assert!(AttachmentStore::open(&scratch.path, "dataset-one").is_err());
        assert_eq!(to_bytes(range, 5).await.unwrap().as_ref(), b"world");

        assert!(AttachmentStore::open(&scratch.path, "dataset-two").is_err());
        let store = AttachmentStore::open(&scratch.path, "dataset-one").unwrap();
        assert_eq!(store.keys().await.unwrap(), std::slice::from_ref(&key));
        assert!(store.verify_inventory(&[key.clone()].into()).is_ok());
        assert_eq!(
            store
                .read(&key, len, [0; 32], Some(6..11))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(
            store
                .read(&key, len + 1, digest, None)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert!(store.read(&key, len, digest, Some(10..12)).await.is_err());
        store.remove(&key).await.unwrap();
        store.remove(&key).await.unwrap();
        assert!(store.keys().await.unwrap().is_empty());
        assert!(store.verify_inventory(&[key].into()).is_err());
    }

    #[tokio::test]
    async fn rejects_oversize_and_removes_uncommitted_objects() {
        let scratch = Scratch::create();
        let store = AttachmentStore::open(&scratch.path, "dataset-one").unwrap();
        assert!(store.begin(MAX_OBJECT_BYTES + 1).await.is_err());
        let mut oversized = store.begin(4).await.unwrap();
        assert_eq!(
            oversized.write(b"excess").await.unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert!(oversized.publish().await.is_err());
        assert!(store.keys().await.unwrap().is_empty());
        assert_eq!(
            fs::read_dir(scratch.path.join("staging")).unwrap().count(),
            0
        );

        let mut pending = store.begin(4).await.unwrap();
        pending.write(b"text").await.unwrap();
        let pending = pending.publish().await.unwrap();
        assert_eq!(store.keys().await.unwrap().len(), 1);
        drop(pending);
        assert!(store.keys().await.unwrap().is_empty());
        assert!(store.remove("../unrelated").await.is_err());

        let abandoned = "0123456789abcdef0123456789abcdef";
        drop(store.0.staging.create_file(abandoned).unwrap());
        drop(store);
        assert!(AttachmentStore::open(&scratch.path, "dataset-two").is_err());
        assert!(scratch.path.join("staging").join(abandoned).exists());
        let _same = AttachmentStore::open(&scratch.path, "dataset-one").unwrap();
        assert!(!scratch.path.join("staging").join(abandoned).exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_roots_and_preserves_unassociated_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let scratch = Scratch::create();
        let unassociated = scratch.path.join("other");
        fs::write(&unassociated, b"keep me").unwrap();
        assert!(AttachmentStore::open(&scratch.path, "dataset-one").is_err());
        assert_eq!(fs::read(&unassociated).unwrap(), b"keep me");
        let alias = scratch.path.join("alias");
        symlink(&scratch.path, &alias).unwrap();
        assert!(AttachmentStore::open(&alias, "dataset-one").is_err());
        fs::set_permissions(&scratch.path, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(AttachmentStore::open(&scratch.path, "dataset-one").is_err());
    }
}

#[cfg(unix)]
mod platform {
    use super::{inventory_limit, unsafe_path};
    use std::{
        ffi::{CStr, CString},
        fs::{File, Permissions},
        io,
        os::{
            fd::{AsRawFd, FromRawFd, IntoRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, PermissionsExt},
            },
        },
        path::{Component, Path},
    };

    const SAFE_OPEN: libc::c_int = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    const DIRECTORY_OPEN: libc::c_int = SAFE_OPEN | libc::O_DIRECTORY | libc::O_RDONLY;

    pub(super) struct Directory {
        file: File,
        device: u64,
    }

    impl Directory {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let mut components = path.components();
            if components.next() != Some(Component::RootDir) {
                return Err(unsafe_path("attachment root must be an absolute path"));
            }
            let mut file = open_at(libc::AT_FDCWD, c"/", DIRECTORY_OPEN)?;
            let mut has_child = false;
            for component in components {
                let Component::Normal(name) = component else {
                    return Err(unsafe_path(
                        "attachment root includes an unsafe path component",
                    ));
                };
                let name = CString::new(name.as_bytes())
                    .map_err(|_| unsafe_path("attachment root contains an invalid name"))?;
                file = open_at(file.as_raw_fd(), &name, DIRECTORY_OPEN)?;
                has_child = true;
            }
            if !has_child {
                return Err(unsafe_path("attachment root must be a dedicated directory"));
            }
            Self::from_file(file)
        }

        fn from_file(file: File) -> io::Result<Self> {
            private(&file, true)?;
            let device = file.metadata()?.dev();
            Ok(Self { file, device })
        }

        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            let name = item(name);
            // SAFETY: The descriptor and the nul-terminated name live through the call.
            let result = unsafe { libc::mkdirat(self.file.as_raw_fd(), name.as_ptr(), 0o700) };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            Self::from_file(open_at(self.file.as_raw_fd(), &name, DIRECTORY_OPEN)?)
        }

        pub(super) fn device(&self) -> u64 {
            self.device
        }

        pub(super) fn open_lock(&self, name: &str) -> io::Result<File> {
            self.open_checked(name, libc::O_RDWR | libc::O_CREAT)
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            self.open_checked(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        }

        pub(super) fn open_file(&self, name: &str) -> io::Result<File> {
            self.open_checked(name, libc::O_RDONLY)
        }

        fn open_checked(&self, name: &str, flags: libc::c_int) -> io::Result<File> {
            let file = open_at(self.file.as_raw_fd(), &item(name), SAFE_OPEN | flags)?;
            private(&file, false)?;
            Ok(file)
        }

        pub(super) fn publish(&self, from: &str, target: &Self, to: &str) -> io::Result<()> {
            // A hard link publishes an already complete file without replacing an existing name.
            let from = item(from);
            let to = item(to);
            // SAFETY: Both descriptors and both nul-terminated names live through the call.
            let result = unsafe {
                libc::linkat(
                    self.file.as_raw_fd(),
                    from.as_ptr(),
                    target.file.as_raw_fd(),
                    to.as_ptr(),
                    0,
                )
            };
            status(result)
        }

        pub(super) fn remove_file(&self, name: &str) -> io::Result<()> {
            let name = item(name);
            // SAFETY: The descriptor and the nul-terminated name live through the call.
            status(unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) })
        }

        pub(super) fn sync(&self) -> io::Result<()> {
            self.file.sync_all()
        }

        pub(super) fn names(&self, max: usize) -> io::Result<Vec<String>> {
            names(&self.file, max)
        }
    }

    pub(super) fn seal(file: &File) -> io::Result<()> {
        file.set_permissions(Permissions::from_mode(0o400))
    }

    fn item(name: &str) -> CString {
        // Callers use fixed internal names or validated hexadecimal object keys.
        CString::new(name).expect("store path component cannot contain NUL")
    }

    fn private(file: &File, directory: bool) -> io::Result<()> {
        let metadata = file.metadata()?;
        // SAFETY: geteuid takes no arguments and reports the current effective user identity.
        let owner = unsafe { libc::geteuid() };
        if (directory && !metadata.is_dir())
            || (!directory && !metadata.is_file())
            || metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
        {
            return Err(unsafe_path(
                "attachment path is not owned privately by the service user",
            ));
        }
        Ok(())
    }

    fn open_at(parent: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        // SAFETY: parent is an open directory or AT_FDCWD and the name is nul-terminated.
        let fd = unsafe { libc::openat(parent, name.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat succeeded and transfers ownership of this new descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn status(result: libc::c_int) -> io::Result<()> {
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn names(file: &File, max: usize) -> io::Result<Vec<String>> {
        struct Reader(*mut libc::DIR);
        impl Drop for Reader {
            fn drop(&mut self) {
                // SAFETY: This guard uniquely owns the open directory stream.
                unsafe { libc::closedir(self.0) };
            }
        }

        // A new open file description has its own directory cursor for concurrent scans.
        let fd = open_at(file.as_raw_fd(), c".", DIRECTORY_OPEN)?.into_raw_fd();
        // SAFETY: fd is an owned, open directory descriptor.
        let reader = unsafe { libc::fdopendir(fd) };
        if reader.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: fdopendir did not take ownership on failure.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        let reader = Reader(reader);
        let mut entries = Vec::new();
        loop {
            // readdir returns NULL both at end and on error. Clear this thread's errno first.
            let errno = errno_ptr()?;
            // SAFETY: errno belongs to this thread and the reader is open. readdir supplies
            // a nul-terminated name valid until the next call on this same stream.
            let name = unsafe {
                *errno = 0;
                let entry = libc::readdir(reader.0);
                if entry.is_null() {
                    if *errno == 0 {
                        return Ok(entries);
                    }
                    return Err(io::Error::from_raw_os_error(*errno));
                }
                CStr::from_ptr((*entry).d_name.as_ptr())
            };
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if entries.len() == max {
                return Err(inventory_limit());
            }
            entries.push(
                name.to_str()
                    .map_err(|_| unsafe_path("attachment directory contains an invalid name"))?
                    .to_owned(),
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn errno_ptr() -> io::Result<*mut libc::c_int> {
        // SAFETY: libc returns a pointer to this thread's errno.
        Ok(unsafe { libc::__errno_location() })
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    fn errno_ptr() -> io::Result<*mut libc::c_int> {
        // SAFETY: libc returns a pointer to this thread's errno.
        Ok(unsafe { libc::__error() })
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    fn errno_ptr() -> io::Result<*mut libc::c_int> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "attachment directory inventory is unavailable on this platform",
        ))
    }
}

#[cfg(windows)]
mod platform {
    use super::{inventory_limit, unsafe_path};
    use std::{
        fs::{self, File, OpenOptions},
        io,
        os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::{Component, Path, PathBuf, Prefix},
        ptr,
        sync::Arc,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_SUCCESS, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
            GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSID,
            SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE,
            WinBuiltinAdministratorsSid, WinCreatorOwnerSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, GetFileInformationByHandle,
            MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL,
        },
        System::{
            SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    const DRIVE_FIXED: u32 = 3;
    const DIRECTORY_FLAGS: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;

    pub(super) struct Directory {
        path: PathBuf,
        // Keep these handles open without share-delete so that parent directories cannot
        // be renamed while a Windows operation resolves a file inside the store.
        handles: Vec<Arc<File>>,
        identity: Arc<Identity>,
        device: u64,
    }

    impl Directory {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let mut components = path.components();
            let Some(Component::Prefix(prefix)) = components.next() else {
                return Err(unsafe_path(
                    "attachment root must be an absolute local path",
                ));
            };
            let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
                return Err(unsafe_path("attachment root must be on a local volume"));
            };
            if components.next() != Some(Component::RootDir) {
                return Err(unsafe_path(
                    "attachment root must be an absolute local path",
                ));
            }
            let drive_root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
            // SAFETY: drive_root is a nul-terminated volume-root path.
            if unsafe { GetDriveTypeW(drive_root.as_ptr()) } != DRIVE_FIXED {
                return Err(unsafe_path(
                    "attachment root must be on a fixed local volume",
                ));
            }
            let mut current = PathBuf::from(format!(r"\\?\{}:\", char::from(drive)));
            let mut handles = vec![Arc::new(open_directory(&current, false)?)];
            let mut parts = components.peekable();
            while let Some(part) = parts.next() {
                let Component::Normal(name) = part else {
                    return Err(unsafe_path(
                        "attachment root includes an unsafe path component",
                    ));
                };
                if name
                    .encode_wide()
                    .any(|unit| matches!(unit, 0 | 58 | 92 | 47))
                {
                    return Err(unsafe_path("attachment root contains an invalid component"));
                }
                current.push(name);
                handles.push(Arc::new(open_directory(&current, parts.peek().is_none())?));
            }
            if handles.len() < 2 {
                return Err(unsafe_path("attachment root must be a dedicated directory"));
            }
            let identity = Arc::new(Identity::current()?);
            let file = handles.last().expect("directory handles cannot be empty");
            identity.check(file)?;
            Ok(Self {
                path: current,
                device: device(file)?,
                handles,
                identity,
            })
        }

        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            let path = self.path.join(name);
            match fs::create_dir(&path) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                _ => {}
            }
            let file = open_directory(&path, true)?;
            self.identity.check(&file)?;
            let device = device(&file)?;
            let mut handles = self.handles.clone();
            handles.push(Arc::new(file));
            Ok(Self {
                path,
                handles,
                identity: self.identity.clone(),
                device,
            })
        }

        pub(super) fn device(&self) -> u64 {
            self.device
        }

        pub(super) fn open_lock(&self, name: &str) -> io::Result<File> {
            self.open_checked(
                name,
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false),
            )
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            self.open_checked(
                name,
                OpenOptions::new().read(true).write(true).create_new(true),
            )
        }

        pub(super) fn open_file(&self, name: &str) -> io::Result<File> {
            self.open_checked(name, OpenOptions::new().read(true))
        }

        fn open_checked(&self, name: &str, options: &mut OpenOptions) -> io::Result<File> {
            let file = options
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(name))?;
            let information = file_information(&file)?;
            if information.dwFileAttributes
                & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                != 0
                || u64::from(information.dwVolumeSerialNumber) != self.device
            {
                return Err(unsafe_path("attachment object is not a regular local file"));
            }
            self.identity.check(&file)?;
            Ok(file)
        }

        pub(super) fn publish(&self, from: &str, target: &Self, to: &str) -> io::Result<()> {
            let from = wide(&self.path.join(from));
            let to = wide(&target.path.join(to));
            // SAFETY: both paths are local, nul-terminated and live through this call.
            // No cross-volume copy or replacement is enabled.
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub(super) fn remove_file(&self, name: &str) -> io::Result<()> {
            fs::remove_file(self.path.join(name))
        }

        pub(super) fn sync(&self) -> io::Result<()> {
            // Windows publishes using a write-through move. FlushFileBuffers does not
            // support a directory handle. Interrupted unlinks can leave reclaimable orphans.
            Ok(())
        }

        pub(super) fn names(&self, max: usize) -> io::Result<Vec<String>> {
            let mut entries = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                if entries.len() == max {
                    return Err(inventory_limit());
                }
                entries.push(
                    entry?.file_name().into_string().map_err(|_| {
                        unsafe_path("attachment directory contains an invalid name")
                    })?,
                );
            }
            Ok(entries)
        }
    }

    pub(super) fn seal(_file: &File) -> io::Result<()> {
        // The private owner ACL limits local writes. Store operations never modify a published file.
        Ok(())
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn open_directory(path: &Path, private: bool) -> io::Result<File> {
        let access = FILE_READ_ATTRIBUTES | if private { READ_CONTROL } else { 0 };
        let file = OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(DIRECTORY_FLAGS)
            .open(path)?;
        let attributes = file_information(&file)?.dwFileAttributes;
        if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            != FILE_ATTRIBUTE_DIRECTORY
        {
            return Err(unsafe_path(
                "attachment path is not a directory or is a reparse point",
            ));
        }
        Ok(file)
    }

    fn file_information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file handle and writable output buffer live through this call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(information)
    }

    fn device(file: &File) -> io::Result<u64> {
        Ok(u64::from(file_information(file)?.dwVolumeSerialNumber))
    }

    struct Sid([u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);

    impl Sid {
        fn user() -> io::Result<Self> {
            let mut token = ptr::null_mut();
            // SAFETY: token is valid writable storage for an owned process token handle.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: OpenProcessToken succeeded and transferred ownership.
            let token = unsafe { OwnedHandle::from_raw_handle(token) };
            let mut data = [0_u64; 32];
            let mut length = 0;
            // SAFETY: the aligned array can hold TOKEN_USER and a maximum-length SID.
            let read = unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    data.as_mut_ptr().cast(),
                    size_of_val(&data) as u32,
                    &mut length,
                )
            };
            if read == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut sid = Self([0; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);
            // SAFETY: GetTokenInformation returned TOKEN_USER and a SID that lives in data.
            let copied = unsafe {
                let info = &*data.as_ptr().cast::<TOKEN_USER>();
                CopySid(
                    SECURITY_MAX_SID_SIZE,
                    sid.0.as_mut_ptr().cast(),
                    info.User.Sid,
                )
            };
            if copied == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sid)
        }

        fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
            let mut sid = Self([0; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);
            let mut length = SECURITY_MAX_SID_SIZE;
            // SAFETY: sid provides an aligned maximum-length SID buffer.
            if unsafe {
                CreateWellKnownSid(
                    kind,
                    ptr::null_mut(),
                    sid.0.as_mut_ptr().cast(),
                    &mut length,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(sid)
        }

        fn same(&self, other: PSID) -> bool {
            // SAFETY: the security calls supply valid SID buffers. EqualSid reads them.
            !other.is_null() && unsafe { EqualSid(self.0.as_ptr().cast_mut().cast(), other) } != 0
        }
    }

    struct Identity {
        user: Sid,
        system: Sid,
        administrator: Sid,
        creator: Sid,
    }

    impl Identity {
        fn current() -> io::Result<Self> {
            Ok(Self {
                user: Sid::user()?,
                system: Sid::well_known(WinLocalSystemSid)?,
                administrator: Sid::well_known(WinBuiltinAdministratorsSid)?,
                creator: Sid::well_known(WinCreatorOwnerSid)?,
            })
        }

        fn check(&self, file: &File) -> io::Result<()> {
            struct SecurityDescriptor(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);
            impl Drop for SecurityDescriptor {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        // SAFETY: the successful GetSecurityInfo allocated this buffer.
                        unsafe { LocalFree(self.0) };
                    }
                }
            }
            let mut owner = ptr::null_mut();
            let mut acl: *mut ACL = ptr::null_mut();
            let mut descriptor = SecurityDescriptor(ptr::null_mut());
            // SAFETY: the file and outputs live through this call. The descriptor owns
            // the resulting owner SID and ACL until this method returns.
            let result = unsafe {
                GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    ptr::null_mut(),
                    &mut acl,
                    ptr::null_mut(),
                    &mut descriptor.0,
                )
            };
            if result != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            if acl.is_null() || !self.user.same(owner) {
                return Err(unsafe_path(
                    "attachment path does not have a private owner ACL",
                ));
            }
            // SAFETY: the validated non-null ACL belongs to descriptor and is still live.
            let count = unsafe { (*acl).AceCount };
            for index in 0..u32::from(count) {
                let mut ace = ptr::null_mut();
                // SAFETY: index and output are valid for this ACL.
                if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
                    return Err(unsafe_path("attachment ACL contains an unreadable entry"));
                }
                // SAFETY: GetAce succeeded and all Windows ACEs start with this header.
                let header = unsafe { &*ace.cast::<ACE_HEADER>() };
                match u32::from(header.AceType) {
                    ACCESS_DENIED_ACE_TYPE => {}
                    ACCESS_ALLOWED_ACE_TYPE
                        if usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>() =>
                    {
                        // SAFETY: the ACE type and size were checked and SidStart embeds its SID.
                        let sid = unsafe {
                            (&raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast()
                        };
                        let creator_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
                            && self.creator.same(sid);
                        if !creator_only
                            && !self.user.same(sid)
                            && !self.system.same(sid)
                            && !self.administrator.same(sid)
                        {
                            return Err(unsafe_path(
                                "attachment ACL grants access outside the service identity",
                            ));
                        }
                    }
                    _ => return Err(unsafe_path("attachment ACL contains an unsupported entry")),
                }
            }
            Ok(())
        }
    }
}
