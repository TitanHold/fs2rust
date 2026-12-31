use crate::config::FsConfig;
use crate::error::FsError;
use crate::types::{FileAttributes, FileEntry, FileTimestamps};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Clock abstraction enabling deterministic timestamp tests.
pub trait ClockOps: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Real wall-clock UTC time provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl ClockOps for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Deterministic fixed clock for unit and integration tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub DateTime<Utc>);

impl ClockOps for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.0
    }
}

/// Abstracted filesystem operations enabling both real Win32/OS execution and deterministic in-memory mocks.
pub trait FileSystemOps: Send + Sync {
    fn exists(&self, path: &Path) -> bool;
    fn metadata(&self, path: &Path) -> Result<FileEntry, FsError>;
    fn read_dir(&self, path: &Path) -> Result<Vec<FileEntry>, FsError>;
    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, FsError>;
    fn read_range(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, FsError>;
    fn write_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError>;
    fn compressed_size(&self, path: &Path) -> Result<u64, FsError>;
    fn set_timestamps(&self, path: &Path, timestamps: &FileTimestamps) -> Result<(), FsError>;
    fn set_attributes(&self, path: &Path, attrs: &FileAttributes) -> Result<(), FsError>;
    fn remove_file(&self, path: &Path) -> Result<(), FsError>;
}

pub fn reject_if_symlink_or_reparse(path: &Path) -> Result<(), FsError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(FsError::from_io(path, e)),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(FsError::PolicyDenied(format!(
                "refusing to mutate symlink or reparse point '{}'",
                path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        if meta.file_type().is_symlink() {
            return Err(FsError::PolicyDenied(format!(
                "refusing to mutate symlink '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Validate and normalize an effective thread count from config.
pub fn resolve_thread_count(cfg: &FsConfig) -> usize {
    cfg.effective_threads()
}

#[derive(Debug, Clone)]
struct MockNode {
    entry: FileEntry,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct MockState {
    nodes: BTreeMap<PathBuf, MockNode>,
    denied_paths: BTreeMap<PathBuf, String>,
}

/// Thread-safe in-memory filesystem mock for deterministic offline unit and integration tests.
#[derive(Debug, Default)]
pub struct MockFileSystem {
    state: Mutex<MockState>,
}

impl MockFileSystem {
    pub fn new() -> Self {
        Self::default()
    }

    fn norm_key(path: &Path) -> PathBuf {
        let sep = std::path::MAIN_SEPARATOR;
        let s = path
            .to_string_lossy()
            .replace(['/', '\\'], std::path::MAIN_SEPARATOR_STR);
        let trimmed = s.trim_end_matches(sep);
        if trimmed.is_empty() {
            PathBuf::from(s)
        } else {
            PathBuf::from(trimmed)
        }
    }

    /// Insert or replace a mock file entry.
    pub fn insert_file(
        &self,
        path: impl AsRef<Path>,
        bytes: Vec<u8>,
        timestamps: FileTimestamps,
        attributes: FileAttributes,
    ) {
        self.insert_file_with_compressed(path, bytes, None, timestamps, attributes);
    }

    /// Insert or replace a mock file entry with an explicit compressed-on-disk size.
    pub fn insert_file_with_compressed(
        &self,
        path: impl AsRef<Path>,
        bytes: Vec<u8>,
        compressed_size: Option<u64>,
        timestamps: FileTimestamps,
        mut attributes: FileAttributes,
    ) {
        let key = Self::norm_key(path.as_ref());
        let name = key
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| key.to_string_lossy().into_owned());
        let extension = key
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        attributes.directory = false;
        let len = bytes.len() as u64;
        let entry = FileEntry {
            path: key.clone(),
            name,
            extension,
            size: len,
            compressed_size: Some(compressed_size.unwrap_or(len)),
            is_dir: false,
            is_symlink: false,
            timestamps,
            attributes,
        };
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        guard.nodes.insert(key, MockNode { entry, bytes });
    }

    /// Insert or replace a mock directory entry.
    pub fn insert_dir(&self, path: impl AsRef<Path>, timestamps: FileTimestamps, mut attributes: FileAttributes) {
        let key = Self::norm_key(path.as_ref());
        let name = key
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| key.to_string_lossy().into_owned());
        attributes.directory = true;
        let entry = FileEntry {
            path: key.clone(),
            name,
            extension: String::new(),
            size: 0,
            compressed_size: Some(0),
            is_dir: true,
            is_symlink: false,
            timestamps,
            attributes,
        };
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        guard.nodes.insert(
            key,
            MockNode {
                entry,
                bytes: Vec::new(),
            },
        );
    }

    /// Mark a path as returning `FsError::PermissionDenied`.
    pub fn deny_path(&self, path: impl AsRef<Path>, reason: impl Into<String>) {
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        guard.denied_paths.insert(Self::norm_key(path.as_ref()), reason.into());
    }

    fn check_denied(guard: &MockState, key: &Path) -> Result<(), FsError> {
        if let Some(reason) = guard.denied_paths.get(key) {
            return Err(FsError::PermissionDenied(format!("{}: {reason}", key.display())));
        }
        Ok(())
    }
}

impl FileSystemOps for MockFileSystem {
    fn exists(&self, path: &Path) -> bool {
        let key = Self::norm_key(path);
        let guard = self.state.lock().expect("mock fs lock poisoned");
        guard.nodes.contains_key(&key)
    }

    fn metadata(&self, path: &Path) -> Result<FileEntry, FsError> {
        let key = Self::norm_key(path);
        let guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        guard
            .nodes
            .get(&key)
            .map(|n| n.entry.clone())
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock path not found: {}", path.display())))
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<FileEntry>, FsError> {
        let key = Self::norm_key(path);
        let guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let parent = guard
            .nodes
            .get(&key)
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock dir not found: {}", path.display())))?;
        if !parent.entry.is_dir {
            return Err(FsError::InvalidPath(format!("not a directory: {}", path.display())));
        }
        let mut out = Vec::new();
        for (child_key, node) in &guard.nodes {
            if child_key != &key && child_key.parent() == Some(key.as_path()) {
                out.push(node.entry.clone());
            }
        }
        Ok(out)
    }

    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, FsError> {
        let key = Self::norm_key(path);
        let guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let node = guard
            .nodes
            .get(&key)
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock file not found: {}", path.display())))?;
        if node.entry.is_dir {
            return Err(FsError::InvalidPath(format!(
                "cannot read dir bytes: {}",
                path.display()
            )));
        }
        Ok(node.bytes.clone())
    }

    fn read_range(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, FsError> {
        let bytes = self.read_bytes(path)?;
        let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
        let end = start.saturating_add(len).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    fn write_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError> {
        let key = Self::norm_key(path);
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let now = Utc::now();
        if let Some(existing) = guard.nodes.get_mut(&key) {
            if existing.entry.is_dir {
                return Err(FsError::InvalidPath(format!(
                    "cannot write bytes to directory: {}",
                    path.display()
                )));
            }
            if existing.entry.attributes.read_only {
                return Err(FsError::PermissionDenied(format!(
                    "cannot write bytes to read-only file: {}",
                    path.display()
                )));
            }
            let len = bytes.len() as u64;
            existing.bytes = bytes.to_vec();
            existing.entry.size = len;
            existing.entry.compressed_size = Some(len);
            existing.entry.timestamps.modified = Some(now);
            return Ok(());
        }

        let name = key
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| key.to_string_lossy().into_owned());
        let extension = key
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let len = bytes.len() as u64;
        let entry = FileEntry {
            path: key.clone(),
            name,
            extension,
            size: len,
            compressed_size: Some(len),
            is_dir: false,
            is_symlink: false,
            timestamps: FileTimestamps {
                created: Some(now),
                modified: Some(now),
                accessed: Some(now),
            },
            attributes: FileAttributes::default(),
        };
        guard.nodes.insert(
            key,
            MockNode {
                entry,
                bytes: bytes.to_vec(),
            },
        );
        Ok(())
    }

    fn compressed_size(&self, path: &Path) -> Result<u64, FsError> {
        let entry = self.metadata(path)?;
        Ok(entry.compressed_size.unwrap_or(entry.size))
    }

    fn set_timestamps(&self, path: &Path, timestamps: &FileTimestamps) -> Result<(), FsError> {
        let key = Self::norm_key(path);
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let node = guard
            .nodes
            .get_mut(&key)
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock path not found: {}", path.display())))?;
        if node.entry.attributes.read_only && !node.entry.is_dir {
            return Err(FsError::PermissionDenied(format!(
                "cannot modify timestamps on read-only file: {}",
                path.display()
            )));
        }
        if let Some(c) = timestamps.created {
            node.entry.timestamps.created = Some(c);
        }
        if let Some(m) = timestamps.modified {
            node.entry.timestamps.modified = Some(m);
        }
        if let Some(a) = timestamps.accessed {
            node.entry.timestamps.accessed = Some(a);
        }
        Ok(())
    }

    fn set_attributes(&self, path: &Path, attrs: &FileAttributes) -> Result<(), FsError> {
        let key = Self::norm_key(path);
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let node = guard
            .nodes
            .get_mut(&key)
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock path not found: {}", path.display())))?;
        let preserved = node.entry.attributes.to_raw() & !FileAttributes::USER_MUTABLE_MASK;
        let requested = attrs.to_raw() & FileAttributes::USER_MUTABLE_MASK;
        node.entry.attributes = FileAttributes::from_raw(preserved | requested);
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), FsError> {
        let key = Self::norm_key(path);
        let mut guard = self.state.lock().expect("mock fs lock poisoned");
        Self::check_denied(&guard, &key)?;
        let node = guard
            .nodes
            .get(&key)
            .ok_or_else(|| FsError::SourceUnavailable(format!("mock file not found: {}", path.display())))?;
        if node.entry.is_dir {
            return Err(FsError::InvalidPath(format!(
                "cannot remove dir via remove_file: {}",
                path.display()
            )));
        }
        if node.entry.attributes.read_only {
            return Err(FsError::PermissionDenied(format!(
                "cannot remove read-only file: {}",
                path.display()
            )));
        }
        guard.nodes.remove(&key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn mock_fs_supports_metadata_read_dir_range_and_mutations() {
        let mock = MockFileSystem::new();
        let dir = Path::new("C:\\mock_root");
        let file = Path::new("C:\\mock_root\\sample.bin");
        let ts = FileTimestamps {
            created: Some(Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap()),
            modified: Some(Utc.with_ymd_and_hms(2024, 1, 2, 0, 0, 0).unwrap()),
            accessed: Some(Utc.with_ymd_and_hms(2024, 1, 3, 0, 0, 0).unwrap()),
        };

        mock.insert_dir(dir, ts, FileAttributes::default());
        mock.insert_file_with_compressed(
            file,
            b"0123456789abcdef".to_vec(),
            Some(8),
            ts,
            FileAttributes::from_raw(FileAttributes::ARCHIVE | FileAttributes::READONLY),
        );

        assert!(mock.exists(file));
        assert_eq!(mock.read_dir(dir).unwrap().len(), 1);
        assert_eq!(mock.read_range(file, 4, 6).unwrap(), b"456789");
        assert_eq!(mock.compressed_size(file).unwrap(), 8);

        // Read-only blocks timestamp change until READONLY is cleared.
        let new_ts = FileTimestamps {
            created: None,
            modified: Some(Utc.with_ymd_and_hms(2025, 5, 5, 5, 5, 5).unwrap()),
            accessed: None,
        };
        assert!(matches!(
            mock.set_timestamps(file, &new_ts),
            Err(FsError::PermissionDenied(_))
        ));

        mock.set_attributes(file, &FileAttributes::from_raw(FileAttributes::ARCHIVE))
            .unwrap();
        mock.set_timestamps(file, &new_ts).unwrap();
        assert_eq!(mock.metadata(file).unwrap().timestamps.modified, new_ts.modified);
    }

    #[test]
    fn write_bytes_works_on_mock_filesystem() {
        let mock = MockFileSystem::new();
        let mock_file = Path::new("C:\\mock_root\\written.bin");
        mock.insert_dir(
            Path::new("C:\\mock_root"),
            FileTimestamps::default(),
            FileAttributes::default(),
        );
        mock.write_bytes(mock_file, b"hello mock").unwrap();
        assert_eq!(mock.read_bytes(mock_file).unwrap(), b"hello mock");
        assert_eq!(mock.metadata(mock_file).unwrap().size, 10);

        mock.write_bytes(mock_file, b"updated bytes!").unwrap();
        assert_eq!(mock.read_bytes(mock_file).unwrap(), b"updated bytes!");
        assert_eq!(mock.metadata(mock_file).unwrap().size, 14);
        assert!(mock.metadata(mock_file).unwrap().timestamps.modified.is_some());

        mock.set_attributes(mock_file, &FileAttributes::from_raw(FileAttributes::READONLY))
            .unwrap();
        assert!(matches!(
            mock.write_bytes(mock_file, b"blocked"),
            Err(FsError::PermissionDenied(_))
        ));
    }
}
