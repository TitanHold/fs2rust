use super::{
    ComApartmentGuard, OwnedCoTaskPwstr, OwnedFindHandle, OwnedHandle, OwnedPropVariant, map_windows_core_err,
    wide_buf_to_string,
};
use crate::aligned_buf::AlignedBuf;
use crate::mft_ads::AdsEntry;
use crate::property_system::FilePropertyEntry;
use crate::reparse::{NtfsLinkEntry, parse_reparse_data_buffer};
use crate::usn_journal::{UsnQueryMode, UsnRecord, parse_usn_ioctl_buffer};
use fs2rust_core::FsError;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io::Read;
use std::mem::{ManuallyDrop, size_of};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_FILES,
    ERROR_NOT_A_REPARSE_POINT, ERROR_NOT_SUPPORTED, GENERIC_READ, PROPERTYKEY,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DeleteFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstFileNameW,
    FindFirstStreamW, FindNextFileNameW, FindNextStreamW, FindStreamInfoStandard, GetFileInformationByHandle,
    OPEN_EXISTING, WIN32_FIND_STREAM_DATA,
};
use windows::Win32::System::Com::StructuredStorage::{
    PROPVARIANT, PROPVARIANT_0_0, PROPVARIANT_0_0_0, PropVariantToStringAlloc,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, IBindCtx};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_GET_REPARSE_POINT, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0,
    READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows::Win32::System::Variant::VT_LPWSTR;
use windows::Win32::UI::Shell::PropertiesSystem::{
    GPS_DEFAULT, GPS_READWRITE, IPropertyDescription, IPropertyStore, PDFF_DEFAULT, PSCoerceToCanonicalValue,
    PSGetNameFromPropertyKey, PSGetPropertyDescription, PSGetPropertyKeyFromName, SHGetPropertyStoreFromParsingName,
};
use windows::core::{HSTRING, Interface, PWSTR};

fn collect_paths(roots: &[PathBuf], recursive: bool) -> Result<Vec<PathBuf>, FsError> {
    let mut out = Vec::new();
    for root in roots {
        if !root.exists() {
            return Err(FsError::SourceUnavailable(format!(
                "path '{}' does not exist",
                root.display()
            )));
        }
        out.push(root.clone());
        if root.is_dir() {
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        let is_symlink = std::fs::symlink_metadata(&p)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false);
                        out.push(p.clone());
                        if recursive && p.is_dir() && !is_symlink {
                            stack.push(p);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn read_stream_preview_and_hash(full_stream_path: &str) -> (String, String) {
    let Ok(mut f) = std::fs::File::open(full_stream_path) else {
        return (String::new(), String::new());
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 4096];
    let mut preview = String::new();
    let mut first = true;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if first {
                    first = false;
                    let plen = n.min(128);
                    preview = String::from_utf8_lossy(&buf[..plen])
                        .replace('\r', "\\r")
                        .replace('\n', "\\n");
                }
            }
            Err(_) => break,
        }
    }
    (preview, hex::encode(hasher.finalize()))
}

pub fn enumerate_ads(
    target_paths: &[PathBuf],
    recursive: bool,
    include_default_data: bool,
) -> Result<Vec<AdsEntry>, FsError> {
    let paths = collect_paths(target_paths, recursive)?;
    let mut out = Vec::new();

    for path in paths {
        let path_str = path.to_string_lossy().to_string();
        let path_w = HSTRING::from(path.as_os_str());
        let mut data = WIN32_FIND_STREAM_DATA::default();
        // SAFETY: `path_w` is a valid NUL-terminated UTF-16 `HSTRING` and `data` is an initialized `WIN32_FIND_STREAM_DATA` matching `FindStreamInfoStandard`.
        let h_res =
            unsafe { FindFirstStreamW(&path_w, FindStreamInfoStandard, (&raw mut data).cast::<c_void>(), None) };
        let h = match h_res {
            Ok(h) => OwnedFindHandle(h),
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_HANDLE_EOF.0 || code == ERROR_FILE_NOT_FOUND.0 {
                    continue;
                }
                if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_SUPPORTED.0 {
                    return Err(FsError::Unsupported(format!(
                        "Alternate Data Streams unsupported on '{}'",
                        path.display()
                    )));
                }
                continue;
            }
        };

        loop {
            let stream_name = wide_buf_to_string(&data.cStreamName);
            let is_default = stream_name.eq_ignore_ascii_case("::$DATA");
            if include_default_data || !is_default {
                let clean_suffix = stream_name
                    .strip_suffix(":$DATA")
                    .or_else(|| stream_name.strip_suffix(":$data"))
                    .unwrap_or(&stream_name);
                let full_stream_path = if is_default {
                    path_str.clone()
                } else {
                    format!("{path_str}{clean_suffix}")
                };
                let (content_preview, sha256) = if is_default {
                    (String::new(), String::new())
                } else {
                    read_stream_preview_and_hash(&full_stream_path)
                };
                let size = u64::try_from(data.StreamSize).unwrap_or(0);
                out.push(AdsEntry {
                    file_path: path_str.clone(),
                    stream_name,
                    full_stream_path,
                    stream_size: size,
                    allocated_size: size,
                    resident: size < 1024,
                    mft_record: None,
                    attributes: "-".to_string(),
                    content_preview,
                    sha256,
                });
            }

            // SAFETY: `h.0` is an active find-stream handle from `FindFirstStreamW` and `data` is a writable `WIN32_FIND_STREAM_DATA`.
            if let Err(e) = unsafe { FindNextStreamW(h.0, (&raw mut data).cast::<c_void>()) } {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_HANDLE_EOF.0 || code == ERROR_NO_MORE_FILES.0 {
                    break;
                }
                break;
            }
        }
    }

    Ok(out)
}

pub fn delete_ads(full_stream_path: &str) -> Result<(), FsError> {
    let w = HSTRING::from(full_stream_path);
    // SAFETY: `w` is a valid NUL-terminated UTF-16 `HSTRING` naming the alternate data stream path.
    unsafe { DeleteFileW(&w) }.map_err(|e| map_windows_core_err("DeleteFileW(ADS)", &e))
}

fn enumerate_hardlinks_for_file(path: &Path) -> Vec<String> {
    let path_w = HSTRING::from(path.as_os_str());
    let mut cap = 512usize;
    let mut buf = vec![0u16; cap];
    let mut len = u32::try_from(cap).expect("512 fits u32");
    // SAFETY: `path_w` is a valid `HSTRING` and `buf` provides `len` writable `u16` elements.
    let first_res = unsafe { FindFirstFileNameW(&path_w, 0, &raw mut len, PWSTR(buf.as_mut_ptr())) };
    let h = match first_res {
        Ok(h) => OwnedFindHandle(h),
        Err(e) => {
            if (e.code().0.cast_unsigned() & 0xFFFF) == ERROR_MORE_DATA.0 && len > 0 {
                cap = (len as usize).max(512);
                buf.resize(cap, 0);
                len = u32::try_from(cap).unwrap_or(u32::MAX);
                // SAFETY: `buf` was resized to `len` `u16` elements to satisfy `ERROR_MORE_DATA`.
                let retry_res = unsafe { FindFirstFileNameW(&path_w, 0, &raw mut len, PWSTR(buf.as_mut_ptr())) };
                match retry_res {
                    Ok(h2) => OwnedFindHandle(h2),
                    Err(_) => return Vec::new(),
                }
            } else {
                return Vec::new();
            }
        }
    };

    let drive_prefix = path
        .to_string_lossy()
        .get(0..2)
        .filter(|s| s.as_bytes().get(1) == Some(&b':'))
        .unwrap_or("")
        .to_string();

    let mut links = Vec::new();
    let push_link = |raw_buf: &[u16], raw_len: u32, list: &mut Vec<String>| {
        let s = wide_buf_to_string(&raw_buf[..raw_buf.len().min(raw_len as usize)]);
        if !s.is_empty() {
            if s.starts_with('\\') && !drive_prefix.is_empty() {
                list.push(format!("{drive_prefix}{s}"));
            } else {
                list.push(s);
            }
        }
    };
    push_link(&buf, len, &mut links);

    loop {
        len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `h.0` is an open find-filename handle and `buf` has `len` writable `u16` elements.
        let next_res = unsafe { FindNextFileNameW(h.0, &raw mut len, PWSTR(buf.as_mut_ptr())) };
        match next_res {
            Ok(()) => push_link(&buf, len, &mut links),
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_MORE_DATA.0 && len > 0 {
                    buf.resize(len as usize + 16, 0);
                    len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
                    // SAFETY: `buf` was resized to `len` `u16` elements to retry `FindNextFileNameW`.
                    if unsafe { FindNextFileNameW(h.0, &raw mut len, PWSTR(buf.as_mut_ptr())) }.is_ok() {
                        push_link(&buf, len, &mut links);
                        continue;
                    }
                }
                break;
            }
        }
    }
    links
}

pub fn inspect_ntfs_links(
    target_paths: &[PathBuf],
    recursive: bool,
    include_hardlinks: bool,
) -> Result<Vec<NtfsLinkEntry>, FsError> {
    let paths = collect_paths(target_paths, recursive)?;
    let mut out = Vec::new();

    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let is_reparse = meta.file_type().is_symlink() || {
            use std::os::windows::fs::MetadataExt;
            (meta.file_attributes() & 0x0400) != 0
        };
        let is_dir = meta.is_dir();

        let path_w = HSTRING::from(path.as_os_str());
        // SAFETY: `path_w` is a valid `HSTRING`; `CreateFileW` opens metadata-only access with `FILE_FLAG_OPEN_REPARSE_POINT`.
        let Ok(h_raw) = (unsafe {
            CreateFileW(
                &path_w,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }) else {
            continue;
        };
        let h = OwnedHandle(h_raw);

        let mut file_info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `h.0` is an open handle and `file_info` is an initialized stack out-struct.
        let (file_id, link_count) = if unsafe { GetFileInformationByHandle(h.0, &raw mut file_info) }.is_ok() {
            (
                (u64::from(file_info.nFileIndexHigh) << 32) | u64::from(file_info.nFileIndexLow),
                file_info.nNumberOfLinks,
            )
        } else {
            (0, 1)
        };

        if is_reparse {
            let mut rbuf = AlignedBuf::zeroed(16_384);
            let mut ret = 0u32;
            // SAFETY: `h.0` is an open reparse-point handle and `rbuf` is an 8-byte aligned 16 KiB output buffer.
            let ioctl_res = unsafe {
                DeviceIoControl(
                    h.0,
                    FSCTL_GET_REPARSE_POINT,
                    None,
                    0,
                    Some(rbuf.as_mut_ptr().cast()),
                    u32::try_from(rbuf.byte_len()).unwrap_or(u32::MAX),
                    Some(&raw mut ret),
                    None,
                )
            };
            match ioctl_res {
                Ok(()) => {
                    let valid = (ret as usize).min(rbuf.byte_len());
                    if let Ok(parsed) = parse_reparse_data_buffer(&rbuf.as_bytes()[..valid], is_dir) {
                        let target_exists = if parsed.is_relative {
                            path.parent()
                                .map(|p| p.join(&parsed.resolved_target).exists())
                                .unwrap_or(false)
                        } else {
                            !parsed.resolved_target.is_empty() && Path::new(&parsed.resolved_target).exists()
                        };
                        out.push(NtfsLinkEntry {
                            link_path: path.to_string_lossy().to_string(),
                            link_type: parsed.kind.as_str().to_string(),
                            target_path: parsed.resolved_target,
                            substitute_name: parsed.substitute_name,
                            print_name: parsed.print_name,
                            is_relative: parsed.is_relative,
                            target_exists,
                            hard_link_count: link_count,
                            file_id,
                            reparse_tag: parsed.tag.to_be_bytes().to_vec(),
                        });
                    }
                }
                Err(e) => {
                    let code = (e.code().0 as u32) & 0xFFFF;
                    if code != ERROR_NOT_A_REPARSE_POINT.0 {
                        tracing::debug!(path = %path.display(), code, "FSCTL_GET_REPARSE_POINT failed");
                    }
                }
            }
        }

        if include_hardlinks && !is_dir && link_count > 1 {
            let siblings = enumerate_hardlinks_for_file(&path);
            for sib in siblings {
                if !sib.eq_ignore_ascii_case(&path.to_string_lossy()) {
                    out.push(NtfsLinkEntry {
                        link_path: path.to_string_lossy().to_string(),
                        link_type: "HardLink".to_string(),
                        target_path: sib.clone(),
                        substitute_name: sib,
                        print_name: String::new(),
                        is_relative: false,
                        target_exists: true,
                        hard_link_count: link_count,
                        file_id,
                        reparse_tag: Vec::new(),
                    });
                }
            }
        }
    }

    Ok(out)
}

fn canonicalize_for_shell(path: &Path) -> Result<String, FsError> {
    if !path.exists() {
        return Err(FsError::SourceUnavailable(format!(
            "file '{}' does not exist",
            path.display()
        )));
    }
    let abs = std::fs::canonicalize(path).map_err(|e| FsError::from_io(path, e))?;
    let s = abs.to_string_lossy();
    Ok(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
}

fn format_property_key(key: &PROPERTYKEY) -> String {
    let g = key.fmtid;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}} {}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
        key.pid
    )
}

pub fn read_file_properties(file_path: &Path) -> Result<Vec<FilePropertyEntry>, FsError> {
    let _com = ComApartmentGuard::init()?;
    let clean_path = canonicalize_for_shell(file_path)?;
    let path_w = HSTRING::from(&clean_path);

    // SAFETY: COM is initialized via `_com` and `path_w` is a canonical Win32 shell path `HSTRING`.
    let store: IPropertyStore = unsafe {
        SHGetPropertyStoreFromParsingName::<_, Option<&IBindCtx>, IPropertyStore>(&path_w, None, GPS_DEFAULT)
    }
    .map_err(|e| map_windows_core_err("SHGetPropertyStoreFromParsingName", &e))?;

    // SAFETY: `store` is a valid `IPropertyStore` COM interface pointer.
    let count = unsafe { store.GetCount() }.map_err(|e| map_windows_core_err("IPropertyStore::GetCount", &e))?;
    let mut entries = Vec::with_capacity(count as usize);

    for i in 0..count {
        let mut key = PROPERTYKEY::default();
        // SAFETY: `store` is valid, `i < count`, and `key` is an initialized out-struct.
        if unsafe { store.GetAt(i, &raw mut key) }.is_err() {
            continue;
        }
        let prop_key_str = format_property_key(&key);
        // SAFETY: `key` is a valid `PROPERTYKEY`; any returned `PWSTR` is immediately wrapped in `OwnedCoTaskPwstr` for `CoTaskMemFree`.
        let canonical_name = unsafe { PSGetNameFromPropertyKey(&raw const key) }
            .ok()
            .map(|pw| OwnedCoTaskPwstr(pw).to_string_lossy())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| prop_key_str.clone());

        let mut display_name = canonical_name.clone();
        let mut desc_ptr: *mut c_void = std::ptr::null_mut();
        let prop_desc_iid = IPropertyDescription::IID;
        // SAFETY: `key` and `prop_desc_iid` are valid and `desc_ptr` receives an owned COM interface pointer on `S_OK`.
        let has_desc = unsafe { PSGetPropertyDescription(&raw const key, &raw const prop_desc_iid, &raw mut desc_ptr) }
            .is_ok()
            && !desc_ptr.is_null();
        let desc_opt: Option<IPropertyDescription> = if has_desc {
            // SAFETY: `PSGetPropertyDescription` succeeded with a non-null `IPropertyDescription` pointer whose ownership transfers to `from_raw`.
            let d: IPropertyDescription = unsafe { IPropertyDescription::from_raw(desc_ptr) };
            // SAFETY: `d` is a valid `IPropertyDescription` COM interface; returned `PWSTR` is freed via `OwnedCoTaskPwstr`.
            if let Ok(dn) = unsafe { d.GetDisplayName() } {
                let s = OwnedCoTaskPwstr(dn).to_string_lossy();
                if !s.is_empty() {
                    display_name = s;
                }
            }
            Some(d)
        } else {
            None
        };

        // SAFETY: `store` is valid and `key` was obtained from `store.GetAt`; returned `PROPVARIANT` is wrapped in `OwnedPropVariant`.
        let pv_res = unsafe { store.GetValue(&raw const key) };
        let pv = match pv_res {
            Ok(v) => OwnedPropVariant(v),
            Err(_) => continue,
        };
        // SAFETY: `pv.0` is an initialized `PROPVARIANT` returned by `IPropertyStore::GetValue`, so reading its `vt` discriminant is valid.
        let vt = unsafe { pv.0.Anonymous.Anonymous.vt.0 };
        let value = if let Some(desc) = &desc_opt {
            // SAFETY: `desc` and `pv.0` are valid COM/PROPVARIANT values; returned `PWSTR` is wrapped in `OwnedCoTaskPwstr`.
            unsafe { desc.FormatForDisplay(&raw const pv.0, PDFF_DEFAULT) }
                .ok()
                .map(|pw| OwnedCoTaskPwstr(pw).to_string_lossy())
                .unwrap_or_else(|| {
                    // SAFETY: `pv.0` is a valid `PROPVARIANT`; returned `PWSTR` is freed by `OwnedCoTaskPwstr`.
                    unsafe { PropVariantToStringAlloc(&raw const pv.0) }
                        .ok()
                        .map(|pw| OwnedCoTaskPwstr(pw).to_string_lossy())
                        .unwrap_or_default()
                })
        } else {
            // SAFETY: `pv.0` is a valid `PROPVARIANT`; returned `PWSTR` is freed by `OwnedCoTaskPwstr`.
            unsafe { PropVariantToStringAlloc(&raw const pv.0) }
                .ok()
                .map(|pw| OwnedCoTaskPwstr(pw).to_string_lossy())
                .unwrap_or_default()
        };

        entries.push(FilePropertyEntry {
            file_path: clean_path.clone(),
            canonical_name,
            property_key: prop_key_str,
            display_name,
            value_type: format!("VT({vt})"),
            value,
            read_only_prop: false,
        });
    }

    Ok(entries)
}

pub fn set_file_property(file_path: &Path, canonical_name: &str, value: &str) -> Result<FilePropertyEntry, FsError> {
    let _com = ComApartmentGuard::init()?;
    let clean_path = canonicalize_for_shell(file_path)?;
    let path_w = HSTRING::from(&clean_path);
    let name_w = HSTRING::from(canonical_name);

    let mut key = PROPERTYKEY::default();
    // SAFETY: `name_w` is a valid NUL-terminated `HSTRING` and `key` is an initialized stack out-struct.
    unsafe { PSGetPropertyKeyFromName(&name_w, &raw mut key) }
        .map_err(|e| FsError::InvalidArgument(format!("unknown property '{canonical_name}': {e}")))?;

    // SAFETY: COM is initialized via `_com` and `path_w` is a canonical Win32 shell path `HSTRING`.
    let store: IPropertyStore = unsafe {
        SHGetPropertyStoreFromParsingName::<_, Option<&IBindCtx>, IPropertyStore>(&path_w, None, GPS_READWRITE)
    }
    .map_err(|e| map_windows_core_err("SHGetPropertyStoreFromParsingName(GPS_READWRITE)", &e))?;

    let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * 2;
    // SAFETY: `CoTaskMemAlloc` allocates `byte_len` bytes on the COM task allocator heap (or returns null on OOM).
    let raw_mem = unsafe { CoTaskMemAlloc(byte_len) };
    if raw_mem.is_null() {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            "CoTaskMemAlloc failed",
        )));
    }
    // SAFETY: `raw_mem` is non-null, 2-byte aligned, and newly allocated with `wide.len() * 2` writable bytes not overlapping `wide`.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), raw_mem.cast::<u16>(), wide.len());
    }
    let mut pv = PROPVARIANT::default();
    pv.Anonymous.Anonymous = ManuallyDrop::new(PROPVARIANT_0_0 {
        vt: VT_LPWSTR,
        wReserved1: 0,
        wReserved2: 0,
        wReserved3: 0,
        Anonymous: PROPVARIANT_0_0_0 {
            pwszVal: PWSTR(raw_mem.cast::<u16>()),
        },
    });
    let mut owned_pv = OwnedPropVariant(pv);

    // SAFETY: `key` is a valid `PROPERTYKEY` and `owned_pv.0` owns a valid `CoTaskMemAlloc`-backed `VT_LPWSTR` `PROPVARIANT`.
    let _ = unsafe { PSCoerceToCanonicalValue(&raw const key, &raw mut owned_pv.0) };
    // SAFETY: `store`, `key`, and `owned_pv.0` are valid initialized COM/PROPVARIANT arguments.
    unsafe { store.SetValue(&raw const key, &raw const owned_pv.0) }
        .map_err(|e| map_windows_core_err("IPropertyStore::SetValue", &e))?;
    // SAFETY: `store` is a valid writable `IPropertyStore` COM interface.
    unsafe { store.Commit() }.map_err(|e| map_windows_core_err("IPropertyStore::Commit", &e))?;

    Ok(FilePropertyEntry {
        file_path: clean_path,
        canonical_name: canonical_name.to_string(),
        property_key: format_property_key(&key),
        display_name: canonical_name.to_string(),
        value_type: "VT_LPWSTR".to_string(),
        value: value.to_string(),
        read_only_prop: false,
    })
}

pub fn clear_file_property(file_path: &Path, canonical_name: &str) -> Result<(), FsError> {
    let _com = ComApartmentGuard::init()?;
    let clean_path = canonicalize_for_shell(file_path)?;
    let path_w = HSTRING::from(&clean_path);
    let name_w = HSTRING::from(canonical_name);

    let mut key = PROPERTYKEY::default();
    // SAFETY: `name_w` is a valid NUL-terminated `HSTRING` and `key` is an initialized stack out-struct.
    unsafe { PSGetPropertyKeyFromName(&name_w, &raw mut key) }
        .map_err(|e| FsError::InvalidArgument(format!("unknown property '{canonical_name}': {e}")))?;

    // SAFETY: COM is initialized via `_com` and `path_w` is a canonical Win32 shell path `HSTRING`.
    let store: IPropertyStore = unsafe {
        SHGetPropertyStoreFromParsingName::<_, Option<&IBindCtx>, IPropertyStore>(&path_w, None, GPS_READWRITE)
    }
    .map_err(|e| map_windows_core_err("SHGetPropertyStoreFromParsingName(GPS_READWRITE)", &e))?;

    // VT_EMPTY clears/removes the property from the store.
    let empty_pv = OwnedPropVariant(PROPVARIANT::default());
    // SAFETY: `store` and `key` are valid and `empty_pv.0` is a zero-initialized `VT_EMPTY` `PROPVARIANT`.
    unsafe { store.SetValue(&raw const key, &raw const empty_pv.0) }
        .map_err(|e| map_windows_core_err("IPropertyStore::SetValue", &e))?;
    // SAFETY: `store` is a valid writable `IPropertyStore` COM interface.
    unsafe { store.Commit() }.map_err(|e| map_windows_core_err("IPropertyStore::Commit", &e))?;

    Ok(())
}

pub fn read_usn_journal(
    device_path: &str,
    start_usn: i64,
    reason_mask: u32,
    max_records: usize,
    mode: UsnQueryMode,
) -> Result<Vec<UsnRecord>, FsError> {
    let dev_w = HSTRING::from(device_path);
    // SAFETY: `dev_w` is a valid volume path `HSTRING`; `CreateFileW` opens read-only shared access to the volume.
    let h = unsafe {
        CreateFileW(
            &dev_w,
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| map_windows_core_err("CreateFileW(USN volume)", &e))?;
    let h = OwnedHandle(h);

    let mut journal_data = USN_JOURNAL_DATA_V0::default();
    let mut ret = 0u32;
    let jdata_sz = u32::try_from(size_of::<USN_JOURNAL_DATA_V0>()).unwrap_or(u32::MAX);
    // SAFETY: `h.0` is an open volume handle and `journal_data` is an initialized stack struct of `jdata_sz` writable bytes.
    unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some((&raw mut journal_data).cast()),
            jdata_sz,
            Some(&raw mut ret),
            None,
        )
    }
    .map_err(|e| map_windows_core_err("FSCTL_QUERY_USN_JOURNAL", &e))?;

    let mut records = Vec::new();
    let mut buf = AlignedBuf::zeroed(65_536);
    let limit = max_records.clamp(1, 100_000);

    match mode {
        UsnQueryMode::Journal => {
            let mut cur_usn = start_usn.max(journal_data.FirstUsn);
            for _ in 0..1024 {
                if records.len() >= limit {
                    break;
                }
                let input = READ_USN_JOURNAL_DATA_V0 {
                    StartUsn: cur_usn,
                    ReasonMask: reason_mask,
                    ReturnOnlyOnClose: 0,
                    Timeout: 0,
                    BytesToWaitFor: 0,
                    UsnJournalID: journal_data.UsnJournalID,
                };
                let mut bytes_ret = 0u32;
                let in_sz = u32::try_from(size_of::<READ_USN_JOURNAL_DATA_V0>()).unwrap_or(u32::MAX);
                let out_sz = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
                // SAFETY: `h.0` is an open volume handle, `input` is an initialized `READ_USN_JOURNAL_DATA_V0`, and `buf` is an 8-byte aligned 64 KiB output buffer.
                let io_res = unsafe {
                    DeviceIoControl(
                        h.0,
                        FSCTL_READ_USN_JOURNAL,
                        Some((&raw const input).cast()),
                        in_sz,
                        Some(buf.as_mut_ptr().cast()),
                        out_sz,
                        Some(&raw mut bytes_ret),
                        None,
                    )
                };
                match io_res {
                    Ok(()) => {
                        let valid = (bytes_ret as usize).min(buf.byte_len());
                        let (next_usn, batch) = parse_usn_ioctl_buffer(&buf.as_bytes()[..valid])?;
                        let empty = batch.is_empty();
                        records.extend(batch);
                        if empty || next_usn <= cur_usn {
                            break;
                        }
                        cur_usn = next_usn;
                    }
                    Err(e) => {
                        let code = (e.code().0 as u32) & 0xFFFF;
                        if code == ERROR_HANDLE_EOF.0 {
                            break;
                        }
                        return Err(map_windows_core_err("FSCTL_READ_USN_JOURNAL", &e));
                    }
                }
            }
        }
        UsnQueryMode::EnumMft => {
            let mut cur_frn = 0u64;
            for _ in 0..1024 {
                if records.len() >= limit {
                    break;
                }
                let input = MFT_ENUM_DATA_V0 {
                    StartFileReferenceNumber: cur_frn,
                    LowUsn: 0,
                    HighUsn: journal_data.NextUsn,
                };
                let mut bytes_ret = 0u32;
                let in_sz = u32::try_from(size_of::<MFT_ENUM_DATA_V0>()).unwrap_or(u32::MAX);
                let out_sz = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
                // SAFETY: `h.0` is an open volume handle, `input` is an initialized `MFT_ENUM_DATA_V0`, and `buf` is an 8-byte aligned 64 KiB output buffer.
                let io_res = unsafe {
                    DeviceIoControl(
                        h.0,
                        FSCTL_ENUM_USN_DATA,
                        Some((&raw const input).cast()),
                        in_sz,
                        Some(buf.as_mut_ptr().cast()),
                        out_sz,
                        Some(&raw mut bytes_ret),
                        None,
                    )
                };
                match io_res {
                    Ok(()) => {
                        let valid = (bytes_ret as usize).min(buf.byte_len());
                        let (next_frn, batch) = parse_usn_ioctl_buffer(&buf.as_bytes()[..valid])?;
                        let next_u64 = next_frn as u64;
                        let empty = batch.is_empty();
                        records.extend(batch);
                        if empty || next_u64 <= cur_frn {
                            break;
                        }
                        cur_frn = next_u64;
                    }
                    Err(e) => {
                        let code = (e.code().0 as u32) & 0xFFFF;
                        if code == ERROR_HANDLE_EOF.0 {
                            break;
                        }
                        return Err(map_windows_core_err("FSCTL_ENUM_USN_DATA", &e));
                    }
                }
            }
        }
    }

    records.truncate(limit);
    Ok(records)
}

#[allow(dead_code)]
fn _unused_btreemap_marker() -> BTreeMap<String, String> {
    BTreeMap::new()
}
