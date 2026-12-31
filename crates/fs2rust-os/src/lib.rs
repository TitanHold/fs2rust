#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use fs2rust_core::{FileAttributes, FileEntry, FileSystemOps, FileTimestamps, FsError, reject_if_symlink_or_reparse};

/// Real OS filesystem implementation using `std::fs` and native Win32 APIs on Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsFileSystem;

impl FileSystemOps for OsFileSystem {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn metadata(&self, path: &Path) -> Result<FileEntry, FsError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| FsError::from_io(path, e))?;
        let target_is_dir = meta.is_dir()
            || (meta.file_type().is_symlink() && std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false));
        let compressed = if !target_is_dir && meta.is_file() {
            self.compressed_size(path).ok()
        } else {
            None
        };
        let mut entry = FileEntry::from_metadata(path.to_path_buf(), &meta, compressed);
        if target_is_dir {
            entry.is_dir = true;
            entry.size = 0;
            entry.extension.clear();
        }
        Ok(entry)
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<FileEntry>, FsError> {
        let rd = std::fs::read_dir(path).map_err(|e| FsError::from_io(path, e))?;
        let mut entries = Vec::new();
        for item in rd {
            let dir_entry = item.map_err(|e| FsError::from_io(path, e))?;
            let child_path = dir_entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&child_path) {
                let target_is_dir = meta.is_dir()
                    || (meta.file_type().is_symlink()
                        && std::fs::metadata(&child_path).map(|m| m.is_dir()).unwrap_or(false));
                let compressed = if !target_is_dir && meta.is_file() {
                    self.compressed_size(&child_path).ok()
                } else {
                    None
                };
                let mut entry = FileEntry::from_metadata(child_path, &meta, compressed);
                if target_is_dir {
                    entry.is_dir = true;
                    entry.size = 0;
                    entry.extension.clear();
                }
                entries.push(entry);
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, FsError> {
        const MAX_OS_READ_BYTES: u64 = 128 * 1024 * 1024;
        reject_if_symlink_or_reparse(path)?;
        let file = File::open(path).map_err(|e| FsError::from_io(path, e))?;
        let meta = file.metadata().map_err(|e| FsError::from_io(path, e))?;
        if !meta.is_file() {
            return Err(FsError::InvalidPath(format!(
                "refusing to read non-regular file '{}'",
                path.display()
            )));
        }
        if meta.len() > MAX_OS_READ_BYTES {
            return Err(FsError::InvalidArgument(format!(
                "file '{}' exceeds maximum read limit ({} bytes > {} bytes)",
                path.display(),
                meta.len(),
                MAX_OS_READ_BYTES
            )));
        }
        let mut buf = Vec::new();
        file.take(MAX_OS_READ_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| FsError::from_io(path, e))?;
        if buf.len() as u64 > MAX_OS_READ_BYTES {
            return Err(FsError::InvalidArgument(format!(
                "file '{}' grew beyond maximum read limit ({} bytes)",
                path.display(),
                MAX_OS_READ_BYTES
            )));
        }
        Ok(buf)
    }

    fn read_range(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, FsError> {
        const MAX_OS_READ_RANGE_BYTES: usize = 128 * 1024 * 1024;
        if len > MAX_OS_READ_RANGE_BYTES {
            return Err(FsError::InvalidArgument(format!(
                "read_range length {len} exceeds maximum read limit ({MAX_OS_READ_RANGE_BYTES} bytes)"
            )));
        }
        reject_if_symlink_or_reparse(path)?;
        let sym_meta = std::fs::symlink_metadata(path).map_err(|e| FsError::from_io(path, e))?;
        if !sym_meta.is_file() {
            return Err(FsError::InvalidPath(format!(
                "refusing to read non-regular file '{}'",
                path.display()
            )));
        }
        let mut file = File::open(path).map_err(|e| FsError::from_io(path, e))?;
        let meta = file.metadata().map_err(|e| FsError::from_io(path, e))?;
        if !meta.is_file() {
            return Err(FsError::InvalidPath(format!(
                "refusing to read non-regular file '{}'",
                path.display()
            )));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| FsError::from_io(path, e))?;
        let mut buf = Vec::new();
        file.take(len as u64)
            .read_to_end(&mut buf)
            .map_err(|e| FsError::from_io(path, e))?;
        Ok(buf)
    }

    fn write_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), FsError> {
        reject_if_symlink_or_reparse(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut tmp_path = None;
        for attempt in 0u32..64 {
            let candidate = parent.join(format!(".fs2rust-write-{pid}-{nanos}-{attempt}.tmp"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                        drop(f);
                        let _ = std::fs::remove_file(&candidate);
                        return Err(FsError::from_io(path, e));
                    }
                    tmp_path = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(FsError::from_io(path, e)),
            }
        }
        let Some(tmp) = tmp_path else {
            return Err(FsError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary file for atomic write",
            )));
        };
        if let Err(e) = reject_if_symlink_or_reparse(path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(FsError::from_io(path, e));
        }
        Ok(())
    }

    fn compressed_size(&self, path: &Path) -> Result<u64, FsError> {
        #[cfg(windows)]
        {
            os_win32::get_compressed_file_size(path)
        }
        #[cfg(not(windows))]
        {
            let meta = std::fs::symlink_metadata(path).map_err(|e| FsError::from_io(path, e))?;
            Ok(meta.len())
        }
    }

    fn set_timestamps(&self, path: &Path, timestamps: &FileTimestamps) -> Result<(), FsError> {
        if timestamps.created.is_none() && timestamps.modified.is_none() && timestamps.accessed.is_none() {
            return Ok(());
        }
        #[cfg(windows)]
        {
            os_win32::set_file_timestamps(path, timestamps)
        }
        #[cfg(not(windows))]
        {
            reject_if_symlink_or_reparse(path)?;
            let meta = std::fs::symlink_metadata(path).map_err(|e| FsError::from_io(path, e))?;
            let file = if meta.is_dir() {
                File::open(path).map_err(|e| FsError::from_io(path, e))?
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .map_err(|e| FsError::from_io(path, e))?
            };
            let mut times = std::fs::FileTimes::new();
            if let Some(m) = timestamps.modified {
                times = times.set_modified(std::time::SystemTime::from(m));
            }
            if let Some(a) = timestamps.accessed {
                times = times.set_accessed(std::time::SystemTime::from(a));
            }
            file.set_times(times).map_err(|e| FsError::from_io(path, e))
        }
    }

    fn set_attributes(&self, path: &Path, attrs: &FileAttributes) -> Result<(), FsError> {
        #[cfg(windows)]
        {
            os_win32::set_file_attributes(path, attrs)
        }
        #[cfg(not(windows))]
        {
            reject_if_symlink_or_reparse(path)?;
            let meta = std::fs::symlink_metadata(path).map_err(|e| FsError::from_io(path, e))?;
            let mut perms = meta.permissions();
            perms.set_readonly(attrs.read_only);
            std::fs::set_permissions(path, perms).map_err(|e| FsError::from_io(path, e))
        }
    }

    fn remove_file(&self, path: &Path) -> Result<(), FsError> {
        reject_if_symlink_or_reparse(path)?;
        std::fs::remove_file(path).map_err(|e| FsError::from_io(path, e))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod os_win32 {
    use std::path::Path;

    use chrono::{DateTime, Utc};
    use fs2rust_core::{
        FileAttributes, FileTimestamps, FsError, datetime_to_windows_filetime_parts, reject_if_symlink_or_reparse,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
        FILETIME, GetLastError, HANDLE, NO_ERROR, SetLastError, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, GetCompressedFileSizeW, GetFileAttributesW,
        GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES, INVALID_FILE_SIZE, OPEN_EXISTING, SetFileAttributesW,
        SetFileTime,
    };
    use windows::core::HSTRING;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was returned by a successful `CreateFileW` call and is closed once on drop.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn map_win32_code(path: &Path, code: u32, detail: &str) -> FsError {
        if code == ERROR_ACCESS_DENIED.0 || code == ERROR_SHARING_VIOLATION.0 {
            FsError::PermissionDenied(format!("{}: {detail} (win32 {code})", path.display()))
        } else if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
            FsError::SourceUnavailable(format!("{}: {detail} (win32 {code})", path.display()))
        } else {
            FsError::Io(std::io::Error::from_raw_os_error(code.cast_signed()))
        }
    }

    fn map_windows_err(path: &Path, err: windows::core::Error) -> FsError {
        let code = err.code().0.cast_unsigned() & 0xFFFF;
        map_win32_code(path, code, &err.to_string())
    }

    fn to_filetime(dt: DateTime<Utc>) -> Result<FILETIME, FsError> {
        let (low, high) = datetime_to_windows_filetime_parts(dt)?;
        Ok(FILETIME {
            dwLowDateTime: low,
            dwHighDateTime: high,
        })
    }

    pub(super) fn set_file_timestamps(path: &Path, timestamps: &FileTimestamps) -> Result<(), FsError> {
        let ct = timestamps.created.map(to_filetime).transpose()?;
        let at = timestamps.accessed.map(to_filetime).transpose()?;
        let mt = timestamps.modified.map(to_filetime).transpose()?;

        let hpath = HSTRING::from(path);
        // SAFETY: `hpath` is a valid null-terminated UTF-16 string; `CreateFileW` returns an owned handle or error.
        let raw_handle = unsafe {
            CreateFileW(
                &hpath,
                FILE_WRITE_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| map_windows_err(path, e))?;
        let handle = OwnedHandle(raw_handle);

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle.0` is a valid open handle and `info` is stack-allocated zeroed storage.
        unsafe { GetFileInformationByHandle(handle.0, &raw mut info) }.map_err(|e| map_windows_err(path, e))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(FsError::PolicyDenied(format!(
                "refusing to modify timestamps on symlink or reparse point '{}'",
                path.display()
            )));
        }

        let ct_ptr = ct.as_ref().map(|v| &raw const *v);
        let at_ptr = at.as_ref().map(|v| &raw const *v);
        let mt_ptr = mt.as_ref().map(|v| &raw const *v);

        // SAFETY: `handle.0` is an open handle with `FILE_WRITE_ATTRIBUTES`; pointers point to stack `FILETIME` values.
        unsafe { SetFileTime(handle.0, ct_ptr, at_ptr, mt_ptr) }.map_err(|e| map_windows_err(path, e))
    }

    pub(super) fn set_file_attributes(path: &Path, attrs: &FileAttributes) -> Result<(), FsError> {
        reject_if_symlink_or_reparse(path)?;
        let hpath = HSTRING::from(path);
        // SAFETY: `hpath` is a valid null-terminated UTF-16 string.
        let current = unsafe { GetFileAttributesW(&hpath) };
        if current == INVALID_FILE_ATTRIBUTES {
            // SAFETY: `GetLastError` reads the thread-local Win32 error code immediately after failure.
            let err: WIN32_ERROR = unsafe { GetLastError() };
            return Err(map_win32_code(path, err.0, "GetFileAttributesW failed"));
        }
        if (current & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(FsError::PolicyDenied(format!(
                "refusing to modify attributes on symlink or reparse point '{}'",
                path.display()
            )));
        }

        let preserved = current & !FileAttributes::USER_MUTABLE_MASK;
        let requested = attrs.to_raw() & FileAttributes::USER_MUTABLE_MASK;
        let mut merged = preserved | requested;
        if merged == 0 {
            merged = FILE_ATTRIBUTE_NORMAL.0;
        }

        // SAFETY: `hpath` is a valid null-terminated UTF-16 string and `merged` is a valid attribute mask.
        unsafe { SetFileAttributesW(&hpath, FILE_FLAGS_AND_ATTRIBUTES(merged)) }.map_err(|e| map_windows_err(path, e))
    }

    pub(super) fn get_compressed_file_size(path: &Path) -> Result<u64, FsError> {
        let hpath = HSTRING::from(path);
        let mut high: u32 = 0;
        // SAFETY: Clear thread-local last error so `NO_ERROR` vs actual failure is unambiguous on 4 GiB-1 low word.
        unsafe { SetLastError(NO_ERROR) };
        // SAFETY: `hpath` is a valid null-terminated UTF-16 string and `high` is a valid mutable `u32`.
        let low = unsafe { GetCompressedFileSizeW(&hpath, Some(&raw mut high)) };
        if low == INVALID_FILE_SIZE {
            // SAFETY: `GetLastError` checks whether `INVALID_FILE_SIZE` is an actual error vs exact `0xFFFF_FFFF` low word.
            let err: WIN32_ERROR = unsafe { GetLastError() };
            if err != NO_ERROR {
                return Err(map_win32_code(path, err.0, "GetCompressedFileSizeW failed"));
            }
        }
        Ok((u64::from(high) << 32) | u64::from(low))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    #[test]
    fn os_fs_sets_timestamps_attributes_and_reads_compressed_size() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("win_probe.txt");
        let subdir = tmp.path().join("sub_folder");
        std::fs::write(&file, b"hello win32 fs_ops").unwrap();
        std::fs::create_dir(&subdir).unwrap();

        let fs = OsFileSystem;
        let entry = fs.metadata(&file).unwrap();
        assert_eq!(entry.size, 18);
        assert!(fs.compressed_size(&file).unwrap() > 0);
        assert_eq!(fs.read_range(&file, 6, 5).unwrap(), b"win32");
        assert!(matches!(
            fs.read_range(&file, 0, usize::MAX),
            Err(FsError::InvalidArgument(_))
        ));
        assert!(matches!(fs.read_range(&subdir, 0, 16), Err(FsError::InvalidPath(_))));
        #[cfg(unix)]
        {
            let link = tmp.path().join("link_probe.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(matches!(fs.read_range(&link, 0, 5), Err(FsError::PolicyDenied(_))));
        }

        let target_dt = Utc.with_ymd_and_hms(2023, 7, 14, 9, 30, 0).unwrap();
        let target_ts = FileTimestamps {
            created: Some(target_dt),
            modified: Some(target_dt),
            accessed: Some(target_dt),
        };

        // Set timestamps on both file and directory (exercises FILE_FLAG_BACKUP_SEMANTICS on Windows).
        fs.set_timestamps(&file, &target_ts).unwrap();
        fs.set_timestamps(&subdir, &target_ts).unwrap();

        let after_file = fs.metadata(&file).unwrap();
        let after_dir = fs.metadata(&subdir).unwrap();
        assert_eq!(after_file.timestamps.modified, Some(target_dt));
        assert_eq!(after_dir.timestamps.modified, Some(target_dt));

        // Toggle Hidden + ReadOnly, verify, and clear before tempdir cleanup.
        let attrs = FileAttributes::parse_flags("RH").unwrap();
        fs.set_attributes(&file, &attrs).unwrap();
        let updated = fs.metadata(&file).unwrap();
        assert!(updated.attributes.read_only);
        #[cfg(windows)]
        assert!(updated.attributes.hidden);

        fs.set_attributes(&file, &FileAttributes::default()).unwrap();
        let cleared = fs.metadata(&file).unwrap();
        assert!(!cleared.attributes.read_only);
        assert!(!cleared.attributes.hidden);
    }

    #[test]
    fn write_bytes_works_on_os_filesystem() {
        let tmp = tempfile::tempdir().unwrap();
        let os_file = tmp.path().join("os_written.bin");
        let os = OsFileSystem;
        os.write_bytes(&os_file, b"hello os").unwrap();
        assert_eq!(os.read_bytes(&os_file).unwrap(), b"hello os");
        os.remove_file(&os_file).unwrap();
        assert!(!os.exists(&os_file));
    }

    #[test]
    fn os_fs_read_dir_and_metadata_identify_directory_junctions_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let target_dir = tmp.path().join("target_dir");
        let root_dir = tmp.path().join("root");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(target_dir.join("inside.txt"), b"hello").unwrap();

        let link_dir = root_dir.join("dir_link");
        #[cfg(windows)]
        let link_created = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&target_dir, &link_dir).is_ok();

        if link_created {
            let os = OsFileSystem;
            let entries = os.read_dir(&root_dir).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_symlink);
            assert!(entries[0].is_dir);
            assert_eq!(entries[0].size, 0);

            let meta = os.metadata(&link_dir).unwrap();
            assert!(meta.is_symlink);
            assert!(meta.is_dir);

            // Dangling junction/symlink must report is_dir = false without error
            std::fs::remove_dir_all(&target_dir).unwrap();
            let dangling_entries = os.read_dir(&root_dir).unwrap();
            assert_eq!(dangling_entries.len(), 1);
            assert!(dangling_entries[0].is_symlink);
            assert!(!dangling_entries[0].is_dir);

            let _ = std::fs::remove_dir(&link_dir);
        }
    }
}
