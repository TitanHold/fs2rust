#![deny(unsafe_op_in_unsafe_fn)]

mod ntfs_entries;
pub use ntfs_entries::*;

use crate::aligned_buf::AlignedBuf;
use crate::app_io::{IoCounters, ProcessIoSnapshot};
use crate::bin_util::{decode_utf16le_nul, read_u32_le};
use crate::disk_counters::{DiskPerformanceRecord, parse_disk_performance};
use crate::disk_smart::{
    DiskSmartRecord, ata_page_to_records, nvme_log_to_records, parse_ata_smart_attributes, parse_nvme_health_log,
};
use crate::drive_letter::{DriveLetterEntry, MountedDeviceTarget, parse_mounted_device_value};
use crate::etw_file::KernelFileRawEvent;
use crate::folder_changes::{FolderChangeEntry, parse_file_notify_buffer};
use chrono::{DateTime, Utc};
use fs2rust_core::{FsError, windows_filetime_to_datetime};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_NOT_ACTIVE, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_READY, ERROR_NOT_SUPPORTED,
    ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DeleteVolumeMountPointW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FindClose, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, OPEN_EXISTING, QueryDosDeviceW, ReadDirectoryChangesW, SetVolumeMountPointW,
};
use windows::Win32::System::Com::StructuredStorage::{PROPVARIANT, PropVariantClear};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_DISABLE_PROVIDER,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, PROPERTY_DATA_DESCRIPTOR,
    ProcessTrace, PropertyStruct, StartTraceW, TDH_INTYPE_ANSISTRING, TDH_INTYPE_FILETIME, TDH_INTYPE_HEXINT32,
    TDH_INTYPE_HEXINT64, TDH_INTYPE_INT8, TDH_INTYPE_INT16, TDH_INTYPE_INT32, TDH_INTYPE_INT64, TDH_INTYPE_POINTER,
    TDH_INTYPE_SIZET, TDH_INTYPE_UINT8, TDH_INTYPE_UINT16, TDH_INTYPE_UINT32, TDH_INTYPE_UINT64,
    TDH_INTYPE_UNICODESTRING, TRACE_EVENT_INFO, TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Ioctl::{
    DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, ProtocolTypeNvme,
    READ_ATTRIBUTES, READ_THRESHOLDS, SENDCMDINPARAMS, SENDCMDOUTPARAMS, SMART_CMD, SMART_CYL_HI, SMART_CYL_LOW,
    SMART_RCV_DRIVE_DATA, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_DATA_DESCRIPTOR,
    STORAGE_PROTOCOL_SPECIFIC_DATA, StorageDeviceProperty, StorageDeviceProtocolSpecificProperty,
};
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumValueW, RegOpenKeyExW};
use windows::Win32::System::Threading::{
    CreateEventW, GetProcessIoCounters, IO_COUNTERS, OpenProcess, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, ResetEvent, WaitForSingleObject,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

static KERNEL_FILE_GUID: GUID = GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289);
const RPC_E_CHANGED_MODE_HRESULT: i32 = 0x8001_0106u32 as i32;
const E_ACCESSDENIED_HRESULT: i32 = 0x8007_0005u32 as i32;
const STG_E_ACCESSDENIED_HRESULT: i32 = 0x8003_0005u32 as i32;

pub(super) struct OwnedHandle(pub(super) HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` is an owned non-null, non-invalid Win32 `HANDLE` closed once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(super) struct OwnedFindHandle(pub(super) HANDLE);

impl Drop for OwnedFindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` is an owned find handle (`FindFirstStreamW`/`FindFirstFileNameW`) closed once on drop.
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` is an owned registry key handle from `RegOpenKeyExW` closed once on drop.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub(super) struct ComApartmentGuard {
    should_uninit: bool,
}

impl ComApartmentGuard {
    pub(super) fn init() -> Result<Self, FsError> {
        // SAFETY: `CoInitializeEx` initializes COM on the calling thread with `COINIT_APARTMENTTHREADED` and no reserved pointer.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            Ok(Self { should_uninit: true })
        } else if hr.0 == RPC_E_CHANGED_MODE_HRESULT {
            Ok(Self { should_uninit: false })
        } else {
            Err(FsError::Unsupported(format!(
                "CoInitializeEx failed: HRESULT 0x{:08X}",
                hr.0 as u32
            )))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with a successful `CoInitializeEx` on the calling thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

pub(super) struct OwnedCoTaskPwstr(pub(super) PWSTR);

impl OwnedCoTaskPwstr {
    pub(super) fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        // SAFETY: `self.0` is a non-null NUL-terminated UTF-16 `CoTaskMemAlloc` string returned by Win32 Shell/Property APIs.
        unsafe { self.0.to_string().unwrap_or_default() }
    }
}

impl Drop for OwnedCoTaskPwstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated on the COM task allocator heap and is freed once on drop.
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast::<c_void>()));
            }
        }
    }
}

pub(super) struct OwnedPropVariant(pub(super) PROPVARIANT);

impl Drop for OwnedPropVariant {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an initialized `PROPVARIANT` owned by `OwnedPropVariant` and cleared once on drop.
        unsafe {
            let _ = PropVariantClear(&raw mut self.0);
        }
    }
}

fn map_win32_err(op: &str, err: WIN32_ERROR) -> FsError {
    if err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD || err == ERROR_SHARING_VIOLATION {
        FsError::PermissionDenied(format!("{op} failed with Win32 code {}", err.0))
    } else if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_JOURNAL_NOT_ACTIVE {
        FsError::SourceUnavailable(format!("{op} failed with Win32 code {}", err.0))
    } else if err == ERROR_INVALID_FUNCTION || err == ERROR_NOT_SUPPORTED {
        FsError::Unsupported(format!("{op} unsupported (Win32 code {})", err.0))
    } else if err == ERROR_INVALID_PARAMETER {
        FsError::InvalidArgument(format!("{op} invalid parameter (Win32 code {})", err.0))
    } else {
        FsError::Io(std::io::Error::from_raw_os_error(err.0 as i32))
    }
}

pub(super) fn map_windows_core_err(op: &str, err: &windows::core::Error) -> FsError {
    let code = err.code().0;
    let win32_code = (code as u32) & 0xFFFF;
    if code == E_ACCESSDENIED_HRESULT
        || code == STG_E_ACCESSDENIED_HRESULT
        || win32_code == ERROR_ACCESS_DENIED.0
        || win32_code == ERROR_PRIVILEGE_NOT_HELD.0
    {
        FsError::PermissionDenied(format!("{op}: {err}"))
    } else if win32_code == ERROR_FILE_NOT_FOUND.0
        || win32_code == ERROR_PATH_NOT_FOUND.0
        || win32_code == ERROR_JOURNAL_NOT_ACTIVE.0
    {
        FsError::SourceUnavailable(format!("{op}: {err}"))
    } else if win32_code == ERROR_INVALID_FUNCTION.0 || win32_code == ERROR_NOT_SUPPORTED.0 {
        FsError::Unsupported(format!("{op}: {err}"))
    } else {
        FsError::Io(std::io::Error::from_raw_os_error(code))
    }
}

pub(super) fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn read_mounted_devices_registry() -> HashMap<String, (Vec<u8>, MountedDeviceTarget)> {
    let mut map = HashMap::new();
    let subkey = HSTRING::from(r"SYSTEM\MountedDevices");
    let mut hkey = HKEY::default();
    // SAFETY: `HKEY_LOCAL_MACHINE` is predefined, `subkey` is a valid `HSTRING`, and `hkey` is a stack out-pointer.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, Some(0), KEY_READ, &raw mut hkey) };
    if status != WIN32_ERROR(0) {
        return map;
    }
    let _guard = OwnedHKey(hkey);

    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 512];
        let mut name_len = u32::try_from(name_buf.len()).expect("512 fits u32");
        let mut val_type = 0u32;
        let mut data_buf = vec![0u8; 1024];
        let mut data_len = u32::try_from(data_buf.len()).expect("1024 fits u32");
        // SAFETY: `hkey` is open via `_guard`, `name_buf` has `name_len` writable `u16`s, and `data_buf` has `data_len` writable bytes.
        let err = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &raw mut name_len,
                None,
                Some(&raw mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&raw mut data_len),
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err == WIN32_ERROR(0) {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            data_buf.truncate(data_len as usize);
            let parsed = parse_mounted_device_value(&data_buf);
            map.insert(name, (data_buf, parsed));
        } else if err != ERROR_MORE_DATA {
            break;
        }
        let Some(next_idx) = idx.checked_add(1) else {
            break;
        };
        idx = next_idx;
    }
    map
}

pub fn list_drive_letters() -> Result<Vec<DriveLetterEntry>, FsError> {
    let reg_map = read_mounted_devices_registry();
    // SAFETY: `GetLogicalDrives` takes no arguments and returns a bitmask of logical drives.
    let mask = unsafe { GetLogicalDrives() };
    let mut entries = Vec::new();

    for bit in 0..26u8 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit) as char;
        let root_str = format!(r"{letter}:\");
        let root_w = HSTRING::from(&root_str);
        // SAFETY: `root_w` is a valid NUL-terminated UTF-16 root path `HSTRING`.
        let drive_type_code = unsafe { GetDriveTypeW(&root_w) };
        let drive_type = match drive_type_code {
            2 => "Removable",
            3 => "Fixed",
            4 => "Remote",
            5 => "CDRom",
            6 => "RamDisk",
            1 => "NoRootDir",
            _ => "Unknown",
        }
        .to_string();

        let dos_name_w = HSTRING::from(format!("{letter}:"));
        let mut dos_buf = [0u16; 512];
        // SAFETY: `dos_name_w` is a valid `HSTRING` and `dos_buf` is a 512-`u16` writable stack buffer.
        let dos_len = unsafe { QueryDosDeviceW(&dos_name_w, Some(&mut dos_buf)) };
        let dos_target = if dos_len > 0 {
            wide_buf_to_string(&dos_buf[..dos_len as usize])
        } else {
            String::new()
        };

        let mut guid_buf = [0u16; 128];
        // SAFETY: `root_w` is a valid `HSTRING` with trailing backslash and `guid_buf` is a 128-`u16` writable buffer.
        let volume_guid = if unsafe { GetVolumeNameForVolumeMountPointW(&root_w, &mut guid_buf) }.is_ok() {
            wide_buf_to_string(&guid_buf)
        } else {
            String::new()
        };

        let mut label_buf = [0u16; 260];
        let mut fs_buf = [0u16; 128];
        let mut serial_raw = 0u32;
        // SAFETY: `root_w` is a valid `HSTRING` and `label_buf`, `serial_raw`, and `fs_buf` are valid writable stack buffers.
        let vol_res = unsafe {
            GetVolumeInformationW(
                &root_w,
                Some(&mut label_buf),
                Some(&raw mut serial_raw),
                None,
                None,
                Some(&mut fs_buf),
            )
        };

        let (connected, volume_label, filesystem, serial_number) = match vol_res {
            Ok(()) => (
                true,
                wide_buf_to_string(&label_buf),
                wide_buf_to_string(&fs_buf),
                format!("{:04X}-{:04X}", serial_raw >> 16, serial_raw & 0xFFFF),
            ),
            Err(e) => {
                let is_not_ready = ((e.code().0 as u32) & 0xFFFF) == ERROR_NOT_READY.0;
                (
                    !is_not_ready && drive_type_code != 5 && drive_type_code != 2,
                    String::new(),
                    String::new(),
                    String::new(),
                )
            }
        };

        let mut total_bytes_val = 0u64;
        let mut free_bytes_val = 0u64;
        let has_free_space = if connected {
            // SAFETY: `root_w` is a valid `HSTRING` and `total_bytes_val`/`free_bytes_val` are initialized stack `u64` out-pointers.
            unsafe {
                GetDiskFreeSpaceExW(
                    &root_w,
                    None,
                    Some(&raw mut total_bytes_val),
                    Some(&raw mut free_bytes_val),
                )
            }
            .is_ok()
        } else {
            false
        };
        let (total_size, free_space) = if has_free_space {
            (Some(total_bytes_val), Some(free_bytes_val))
        } else {
            (None, None)
        };

        let reg_key = format!(r"\DosDevices\{letter}:");
        let reg_target = reg_map.get(&reg_key).map(|(_, t)| t.clone());
        let partition_scheme = reg_target
            .as_ref()
            .map(|t| t.scheme_name().to_string())
            .unwrap_or_else(|| "Unknown".to_string());
        let device_target = if !dos_target.is_empty() {
            dos_target
        } else {
            reg_target
                .as_ref()
                .map(MountedDeviceTarget::display_target)
                .unwrap_or_default()
        };

        entries.push(DriveLetterEntry {
            drive_letter: root_str,
            drive_type,
            volume_guid,
            volume_label,
            filesystem,
            serial_number,
            total_size,
            free_space,
            device_target,
            partition_scheme,
            connected,
            mounted_device_target: reg_target,
        });
    }

    Ok(entries)
}

pub fn set_volume_mount_point(mount_point: &str, volume_guid: &str) -> Result<(), FsError> {
    let mp_w = HSTRING::from(mount_point);
    let vg_w = HSTRING::from(volume_guid);
    // SAFETY: `mp_w` and `vg_w` are valid NUL-terminated UTF-16 `HSTRING` arguments.
    unsafe { SetVolumeMountPointW(&mp_w, &vg_w) }.map_err(|e| map_windows_core_err("SetVolumeMountPointW", &e))
}

pub fn delete_volume_mount_point(mount_point: &str) -> Result<(), FsError> {
    let mp_w = HSTRING::from(mount_point);
    // SAFETY: `mp_w` is a valid NUL-terminated UTF-16 `HSTRING` argument.
    unsafe { DeleteVolumeMountPointW(&mp_w) }.map_err(|e| map_windows_core_err("DeleteVolumeMountPointW", &e))
}

pub fn query_disk_counters(device_paths: &[String]) -> Result<Vec<DiskPerformanceRecord>, FsError> {
    let targets: Vec<String> = if device_paths.is_empty() {
        (0..16u32).map(|i| format!(r"\\.\PhysicalDrive{i}")).collect()
    } else {
        device_paths.to_vec()
    };

    let mut out = Vec::new();
    let mut saw_access_denied = false;
    let mut saw_disabled = false;

    for dev in targets {
        let dev_w = HSTRING::from(&dev);
        // SAFETY: `dev_w` is a valid `HSTRING`; `CreateFileW` opens metadata-only access (`dwDesiredAccess = 0`) to the physical drive.
        let handle_res = unsafe {
            CreateFileW(
                &dev_w,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        };
        let handle = match handle_res {
            Ok(h) => OwnedHandle(h),
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_ACCESS_DENIED.0 {
                    saw_access_denied = true;
                }
                continue;
            }
        };

        let mut buf = AlignedBuf::zeroed(size_of::<DISK_PERFORMANCE>());
        let mut bytes_ret = 0u32;
        let out_sz = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
        // SAFETY: `handle.0` is an open drive handle and `buf` is an 8-byte aligned `DISK_PERFORMANCE`-sized writable buffer.
        let io_res = unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_DISK_PERFORMANCE,
                None,
                0,
                Some(buf.as_mut_ptr().cast()),
                out_sz,
                Some(&raw mut bytes_ret),
                None,
            )
        };
        match io_res {
            Ok(()) => {
                let valid = (bytes_ret as usize).min(buf.byte_len());
                if let Ok(rec) = parse_disk_performance(&dev, &buf.as_bytes()[..valid]) {
                    out.push(rec);
                }
            }
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_ACCESS_DENIED.0 {
                    saw_access_denied = true;
                } else if code == ERROR_INVALID_FUNCTION.0 || code == ERROR_NOT_SUPPORTED.0 {
                    saw_disabled = true;
                }
            }
        }
    }

    if out.is_empty() {
        if saw_access_denied {
            return Err(FsError::PermissionDenied(
                "IOCTL_DISK_PERFORMANCE denied; run elevated as Administrator".to_string(),
            ));
        }
        if saw_disabled {
            return Err(FsError::SourceUnavailable(
                "disk performance counters disabled (run 'diskperf -y' elevated to enable)".to_string(),
            ));
        }
    }
    Ok(out)
}

#[derive(Default)]
struct EtwFileSink {
    stop_flag: AtomicBool,
    max_events: usize,
    events: Mutex<Vec<KernelFileRawEvent>>,
}

/// Decodes TDH top-level properties from a live ETW `EVENT_RECORD`.
///
/// # Safety
/// `rec` must point to a valid live `EVENT_RECORD` supplied by `ProcessTrace` for the duration of the call.
// SAFETY: Caller guarantees `rec` is a valid ETW `EVENT_RECORD` provided synchronously during `ProcessTrace`.
unsafe fn extract_kernel_file_tdh(
    rec: &EVENT_RECORD,
    event_id: u16,
    pid: u32,
    timestamp: DateTime<Utc>,
) -> KernelFileRawEvent {
    let mut irp_ptr = 0u64;
    let mut file_object = 0u64;
    let mut file_key = 0u64;
    let mut io_size = 0u32;
    let mut nt_status = 0u32;
    let mut io_flags = 0u32;
    let mut file_path = String::new();

    let mut info_sz = 0u32;
    // SAFETY: `rec` is a valid `EVENT_RECORD` supplied by `ProcessTrace`, and `info_sz` is writable stack storage.
    let st = unsafe { TdhGetEventInformation(rec, None, None, &raw mut info_sz) };
    if info_sz > 0 && (st == 0 || st == 122) {
        let mut buf = AlignedBuf::zeroed(info_sz as usize);
        let mut out_sz = info_sz;
        let info_ptr = buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>();
        // SAFETY: `rec` is valid and `buf` has 8-byte alignment and `out_sz` writable bytes.
        let got_info = unsafe { TdhGetEventInformation(rec, None, Some(info_ptr), &raw mut out_sz) };
        if got_info == 0 {
            let valid_len = (out_sz as usize).min(buf.byte_len());
            // SAFETY: `TdhGetEventInformation` populated a valid `TRACE_EVENT_INFO` within `valid_len` bytes.
            if let Some(info) = unsafe { buf.as_ref_with_len::<TRACE_EVENT_INFO>(valid_len) } {
                let arr_off = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
                let max_fit = valid_len.saturating_sub(arr_off) / size_of::<EVENT_PROPERTY_INFO>();
                let count = (info.TopLevelPropertyCount as usize).min(64).min(max_fit);
                // SAFETY: `arr_off` and `count` are bounded by `valid_len` within `buf`.
                let props_slice = unsafe { buf.as_slice_at_with_len::<EVENT_PROPERTY_INFO>(arr_off, count, valid_len) }
                    .unwrap_or(&[]);

                for epi in props_slice {
                    if (epi.Flags.0 & PropertyStruct.0) != 0 {
                        continue;
                    }
                    let Some(name_wide) = buf.read_utf16_nul_within(epi.NameOffset as usize, valid_len) else {
                        continue;
                    };
                    let name = wide_buf_to_string(&name_wide);
                    if name.is_empty() {
                        continue;
                    }
                    let desc = PROPERTY_DATA_DESCRIPTOR {
                        PropertyName: name_wide.as_ptr() as u64,
                        ArrayIndex: u32::MAX,
                        Reserved: 0,
                    };
                    let mut prop_sz = 0u32;
                    // SAFETY: `rec` and `desc` (`name_wide` outlives the call) are valid; `prop_sz` receives required byte size.
                    let sz_status = unsafe { TdhGetPropertySize(rec, None, &[desc], &raw mut prop_sz) };
                    if sz_status != 0 || prop_sz == 0 || prop_sz > 65_536 {
                        continue;
                    }
                    let mut pbuf = vec![0u8; prop_sz as usize];
                    // SAFETY: `rec` and `desc` are valid and `pbuf` has `prop_sz` writable bytes.
                    if unsafe { TdhGetProperty(rec, None, &[desc], &mut pbuf) } != 0 {
                        continue;
                    }
                    // SAFETY: `epi` was checked non-struct above, so `Anonymous1.nonStructType` is the active union field.
                    let in_type = i32::from(unsafe { epi.Anonymous1.nonStructType.InType });
                    let as_u64 = |b: &[u8]| -> Option<u64> {
                        if in_type == TDH_INTYPE_UINT8.0 || in_type == TDH_INTYPE_INT8.0 {
                            b.first().copied().map(u64::from)
                        } else if (in_type == TDH_INTYPE_UINT16.0 || in_type == TDH_INTYPE_INT16.0) && b.len() >= 2 {
                            Some(u64::from(u16::from_le_bytes([b[0], b[1]])))
                        } else if (in_type == TDH_INTYPE_UINT32.0
                            || in_type == TDH_INTYPE_INT32.0
                            || in_type == TDH_INTYPE_HEXINT32.0)
                            && b.len() >= 4
                        {
                            read_u32_le(b, 0).ok().map(u64::from)
                        } else if (in_type == TDH_INTYPE_UINT64.0
                            || in_type == TDH_INTYPE_INT64.0
                            || in_type == TDH_INTYPE_HEXINT64.0
                            || in_type == TDH_INTYPE_FILETIME.0)
                            && b.len() >= 8
                        {
                            Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
                        } else if in_type == TDH_INTYPE_POINTER.0 || in_type == TDH_INTYPE_SIZET.0 {
                            if b.len() >= 8 {
                                Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
                            } else if b.len() >= 4 {
                                read_u32_le(b, 0).ok().map(u64::from)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };

                    if in_type == TDH_INTYPE_UNICODESTRING.0 {
                        let s = decode_utf16le_nul(&pbuf);
                        if matches!(name.as_str(), "FileName" | "OpenPath" | "FilePath" | "TargetName")
                            && file_path.is_empty()
                        {
                            file_path = s;
                        }
                    } else if in_type == TDH_INTYPE_ANSISTRING.0 {
                        let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
                        let s = String::from_utf8_lossy(&pbuf[..end]).to_string();
                        if matches!(name.as_str(), "FileName" | "OpenPath" | "FilePath" | "TargetName")
                            && file_path.is_empty()
                        {
                            file_path = s;
                        }
                    } else if let Some(val) = as_u64(&pbuf) {
                        match name.as_str() {
                            "IrpPtr" | "Irp" => irp_ptr = val,
                            "FileObject" => file_object = val,
                            "FileKey" => file_key = val,
                            "IoSize" | "TransferSize" => {
                                io_size = u32::try_from(val.min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
                            }
                            "Status" | "NtStatus" => {
                                nt_status = u32::try_from(val & u64::from(u32::MAX)).unwrap_or(0);
                            }
                            "IoFlags" | "Flags" => {
                                io_flags = u32::try_from(val & u64::from(u32::MAX)).unwrap_or(0);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    KernelFileRawEvent {
        event_id,
        pid,
        tid: rec.EventHeader.ThreadId,
        timestamp,
        irp_ptr,
        file_object,
        file_key,
        io_size,
        nt_status,
        io_flags,
        file_path,
        process_name: String::new(),
    }
}

/// ETW `BufferCallback` checking whether the capture stop flag has been triggered.
///
/// # Safety
/// Must only be invoked by `ProcessTrace` with a valid `EVENT_TRACE_LOGFILEW` whose `Context` points to `EtwFileSink`.
// SAFETY: Callback ABI and `EVENT_TRACE_LOGFILEW`/`EtwFileSink` lifetimes are guaranteed by `capture_kernel_file_events`.
unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    // SAFETY: `logfile` is non-null and valid for the duration of the `ProcessTrace` buffer callback.
    let lf = unsafe { &*logfile };
    if lf.Context.is_null() {
        return 0;
    }
    // SAFETY: `lf.Context` points to the heap-allocated `EtwFileSink` kept alive until `worker.join()` completes.
    let sink = unsafe { &*(lf.Context.cast::<EtwFileSink>()) };
    u32::from(!sink.stop_flag.load(Ordering::Acquire))
}

/// ETW `EventRecordCallback` collecting `Kernel-File` events into `EtwFileSink`.
///
/// # Safety
/// Must only be invoked by `ProcessTrace` with a valid `EVENT_RECORD` whose `UserContext` points to `EtwFileSink`.
// SAFETY: Callback ABI and `EVENT_RECORD`/`EtwFileSink` lifetimes are guaranteed by `capture_kernel_file_events`.
unsafe extern "system" fn etw_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: `record` is non-null and valid for the duration of the `ProcessTrace` record callback.
    let rec = unsafe { &*record };
    if rec.UserContext.is_null() {
        return;
    }
    // SAFETY: `rec.UserContext` points to the heap-allocated `EtwFileSink` kept alive until `worker.join()` completes.
    let sink = unsafe { &*(rec.UserContext.cast::<EtwFileSink>()) };
    if sink.stop_flag.load(Ordering::Acquire) {
        return;
    }
    let pid = rec.EventHeader.ProcessId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let ts_raw = rec.EventHeader.TimeStamp;
    let timestamp = u64::try_from(ts_raw)
        .ok()
        .and_then(windows_filetime_to_datetime)
        .unwrap_or_else(Utc::now);

    // SAFETY: `rec` is a valid live `EVENT_RECORD` provided by `ProcessTrace`.
    let ev = unsafe { extract_kernel_file_tdh(rec, event_id, pid, timestamp) };
    if let Ok(mut guard) = sink.events.lock() {
        if guard.len() < sink.max_events {
            guard.push(ev);
        }
        if guard.len() >= sink.max_events {
            sink.stop_flag.store(true, Ordering::Release);
        }
    }
}

fn init_etw_properties(buf: &mut AlignedBuf) -> Option<*mut EVENT_TRACE_PROPERTIES> {
    buf.zero_fill();
    let total_prop_bytes = u32::try_from(buf.capacity_bytes()).unwrap_or(u32::MAX);
    // SAFETY: `buf` was zero-filled and `EVENT_TRACE_PROPERTIES` is a POD C struct for which all-zero bytes are valid.
    let props = unsafe { buf.as_mut::<EVENT_TRACE_PROPERTIES>()? };
    props.Wnode.BufferSize = total_prop_bytes;
    props.Wnode.Flags = 0x0002_0000; // WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 2; // UTC SystemTime / FILETIME
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.LoggerNameOffset = u32::try_from(size_of::<EVENT_TRACE_PROPERTIES>()).expect("struct size fits u32");
    Some(&raw mut *props)
}

struct EtwSessionGuard {
    trace_handle: CONTROLTRACE_HANDLE,
    consumer_handle: Option<PROCESSTRACE_HANDLE>,
    name_w: Vec<u16>,
    stop_buf: AlignedBuf,
}

impl Drop for EtwSessionGuard {
    fn drop(&mut self) {
        // SAFETY: Disables the provider on `self.trace_handle` with no extra pointers.
        let _ = unsafe {
            EnableTraceEx2(
                self.trace_handle,
                &raw const KERNEL_FILE_GUID,
                EVENT_CONTROL_CODE_DISABLE_PROVIDER.0,
                0,
                0,
                0,
                0,
                None::<*const ENABLE_TRACE_PARAMETERS>,
            )
        };
        if let Some(props) = init_etw_properties(&mut self.stop_buf) {
            // SAFETY: Stops the ETW session with an aligned `EVENT_TRACE_PROPERTIES` buffer and NUL-terminated `name_w`.
            let _ = unsafe {
                ControlTraceW(
                    self.trace_handle,
                    PCWSTR(self.name_w.as_ptr()),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
        }
        if let Some(ch) = self.consumer_handle.take() {
            // SAFETY: `ch` is owned by `self.consumer_handle` and closed at most once via `.take()`.
            let _ = unsafe { CloseTrace(ch) };
        }
    }
}

pub fn capture_kernel_file_events(
    duration_ms: u64,
    max_events: usize,
    include_op_end: bool,
) -> Result<Vec<KernelFileRawEvent>, FsError> {
    let session_name = format!("fs2rust-ntfs-kfile-{}", std::process::id());
    let name_w: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
    let prop_bytes = size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2 + 128;
    let mut stop_buf = AlignedBuf::zeroed(prop_bytes);
    let mut start_buf = AlignedBuf::zeroed(prop_bytes);

    let sink_ptr = Box::into_raw(Box::new(EtwFileSink {
        stop_flag: AtomicBool::new(false),
        max_events: max_events.clamp(1, 65_536),
        events: Mutex::new(Vec::new()),
    }));

    // Stop any stale session using a separate buffer so ControlTraceW(STOP) never corrupts
    // the properties struct passed to StartTraceW.
    if let Some(stop_props) = init_etw_properties(&mut stop_buf) {
        // SAFETY: `stop_props` is an aligned `EVENT_TRACE_PROPERTIES` buffer and `name_w` is NUL-terminated UTF-16.
        let _ = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(name_w.as_ptr()),
                stop_props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }

    let Some(start_props) = init_etw_properties(&mut start_buf) else {
        // SAFETY: `sink_ptr` was created via `Box::into_raw` and has not been shared or freed yet.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(FsError::SourceUnavailable(
            "failed to initialize aligned EVENT_TRACE_PROPERTIES buffer".to_string(),
        ));
    };

    let mut trace_handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `start_props` is an aligned `EVENT_TRACE_PROPERTIES` buffer, `name_w` is NUL-terminated, and `trace_handle` is stack storage.
    let err = unsafe { StartTraceW(&raw mut trace_handle, PCWSTR(name_w.as_ptr()), start_props) };
    if err != WIN32_ERROR(0) {
        // SAFETY: `sink_ptr` was created via `Box::into_raw` and `StartTraceW` failed before registering callbacks.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        if err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD {
            return Err(FsError::PermissionDenied(format!(
                "StartTraceW('{session_name}') denied (Win32 {}); run as Administrator or join 'Performance Log Users'",
                err.0
            )));
        }
        return Err(map_win32_err("StartTraceW", err));
    }

    let mut guard = EtwSessionGuard {
        trace_handle,
        consumer_handle: None,
        name_w: name_w.clone(),
        stop_buf,
    };

    let keywords = if include_op_end { 0x1F70u64 } else { 0x1F30u64 };
    // SAFETY: `trace_handle` is an active ETW session handle and `KERNEL_FILE_GUID` is a static provider GUID.
    let enable_err = unsafe {
        EnableTraceEx2(
            trace_handle,
            &raw const KERNEL_FILE_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            5, // TRACE_LEVEL_VERBOSE
            keywords,
            0,
            0,
            None::<*const ENABLE_TRACE_PARAMETERS>,
        )
    };
    if enable_err != WIN32_ERROR(0) {
        drop(guard);
        // SAFETY: `guard` stopped the ETW session and `OpenTraceW` has not been called yet, so `sink_ptr` has no aliases.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(map_win32_err("EnableTraceEx2(Kernel-File)", enable_err));
    }

    let mut log_name_w = name_w;
    // SAFETY: `EVENT_TRACE_LOGFILEW` is a POD C struct valid when all-zero initialized.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    logfile.LoggerName = PWSTR(log_name_w.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_record_callback);
    logfile.BufferCallback = Some(etw_buffer_callback);
    logfile.Context = sink_ptr.cast();

    // SAFETY: `logfile` is initialized with valid logger name, callbacks, and `sink_ptr` context.
    let consumer = unsafe { OpenTraceW(&raw mut logfile) };
    if consumer.Value == u64::MAX {
        drop(guard);
        // SAFETY: `guard` stopped the ETW session and `OpenTraceW` failed, so `sink_ptr` has no active callbacks.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(FsError::SourceUnavailable(format!(
            "OpenTraceW('{session_name}') failed"
        )));
    }
    guard.consumer_handle = Some(consumer);

    let wait_ms = duration_ms.clamp(50, 30_000);
    // SAFETY: `sink_ptr` remains valid until `Box::from_raw` after `std::thread::scope` joins the `ProcessTrace` worker.
    let sink_ref = unsafe { &*sink_ptr };
    std::thread::scope(|s| {
        let worker = s.spawn(move || {
            let handles = [consumer];
            // SAFETY: `consumer` is a valid `PROCESSTRACE_HANDLE` kept alive for the duration of `ProcessTrace`.
            let _ = unsafe { ProcessTrace(&handles, None, None) };
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
        while std::time::Instant::now() < deadline && !sink_ref.stop_flag.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        sink_ref.stop_flag.store(true, Ordering::Release);
        if let Some(props_ptr) = init_etw_properties(&mut guard.stop_buf) {
            // SAFETY: `guard.trace_handle` is active, `guard.name_w` is NUL-terminated, and `props_ptr` is aligned.
            let _ = unsafe {
                ControlTraceW(
                    guard.trace_handle,
                    PCWSTR(guard.name_w.as_ptr()),
                    props_ptr,
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
        }
        if let Some(ch) = guard.consumer_handle.take() {
            // SAFETY: `ch` is owned by `guard.consumer_handle` and closed once via `.take()`.
            let _ = unsafe { CloseTrace(ch) };
        }
        let _ = worker.join();
    });

    drop(guard);
    // SAFETY: `std::thread::scope` joined `worker` and `guard` stopped the ETW session, so no callbacks remain.
    let sink = unsafe { Box::from_raw(sink_ptr) };
    let events = sink.events.into_inner().unwrap_or_default();
    Ok(events)
}

pub fn watch_folder_changes(
    watch_dir: &Path,
    recursive: bool,
    duration_ms: u64,
    max_events: usize,
) -> Result<Vec<FolderChangeEntry>, FsError> {
    let dir_w = HSTRING::from(watch_dir.as_os_str());
    // SAFETY: `dir_w` is a valid `HSTRING`; opens the directory with `FILE_LIST_DIRECTORY` and `FILE_FLAG_OVERLAPPED`.
    let h_dir = unsafe {
        CreateFileW(
            &dir_w,
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|e| map_windows_core_err("CreateFileW(watch_dir)", &e))?;
    let h_dir = OwnedHandle(h_dir);

    // SAFETY: Creates an unnamed manual-reset Win32 event object with default security attributes.
    let event =
        unsafe { CreateEventW(None, true, false, None) }.map_err(|e| map_windows_core_err("CreateEventW", &e))?;
    let event = OwnedHandle(event);

    let mut buf = AlignedBuf::zeroed(65_536);
    let mut all_entries = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(duration_ms.clamp(25, 30_000));
    let notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_DIR_NAME
        | FILE_NOTIFY_CHANGE_ATTRIBUTES
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_LAST_WRITE;

    while all_entries.len() < max_events {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        // SAFETY: `event.0` is a valid manual-reset event handle; reset before each overlapped request to avoid stale signaled state.
        let _ = unsafe { ResetEvent(event.0) };
        // SAFETY: `OVERLAPPED` is a POD C struct for which all-zero initialization is valid.
        let mut overlapped: OVERLAPPED = unsafe { zeroed() };
        overlapped.hEvent = event.0;

        let buf_len = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
        // SAFETY: `h_dir.0` is an open overlapped directory handle, and `buf`/`overlapped` stay alive until completion or `CancelIoEx` + `GetOverlappedResult(..., true)`.
        let issued = unsafe {
            ReadDirectoryChangesW(
                h_dir.0,
                buf.as_mut_ptr().cast(),
                buf_len,
                recursive,
                notify_filter,
                None,
                Some(&raw mut overlapped),
                None,
            )
        };
        if let Err(e) = issued {
            return Err(map_windows_core_err("ReadDirectoryChangesW", &e));
        }

        let wait_ms = u32::try_from(remaining.as_millis().min(u128::from(u32::MAX - 1))).unwrap_or(u32::MAX - 1);
        // SAFETY: `event.0` is a valid manual-reset event handle owned by `event`.
        let wait_res = unsafe { WaitForSingleObject(event.0, wait_ms) };
        if wait_res == WAIT_OBJECT_0 {
            let mut bytes_ret = 0u32;
            // SAFETY: `h_dir.0` and `overlapped` correspond to the signaled `ReadDirectoryChangesW` request.
            if let Err(e) = unsafe { GetOverlappedResult(h_dir.0, &raw const overlapped, &raw mut bytes_ret, false) } {
                // SAFETY: Cancel any still-pending async IRP on `h_dir.0`.
                let _ = unsafe { CancelIoEx(h_dir.0, Some(&raw const overlapped)) };
                // SAFETY: Drain the cancelled IRP before `overlapped` and `buf` drop on error return.
                let _ = unsafe { GetOverlappedResult(h_dir.0, &raw const overlapped, &raw mut bytes_ret, true) };
                return Err(map_windows_core_err("GetOverlappedResult", &e));
            }
            if bytes_ret == 0 {
                tracing::warn!(
                    path = %watch_dir.display(),
                    "ReadDirectoryChangesW buffer overflow (ERROR_NOTIFY_ENUM_DIR)"
                );
                continue;
            }
            let valid = (bytes_ret as usize).min(buf.byte_len());
            let parsed = parse_file_notify_buffer(watch_dir, &buf.as_bytes()[..valid], Utc::now())?;
            all_entries.extend(parsed);
        } else {
            // Timeout or error: cancel pending async I/O and await completion before dropping buf.
            let mut bytes_ret = 0u32;
            // SAFETY: Cancels the in-flight overlapped request on `h_dir.0`.
            let _ = unsafe { CancelIoEx(h_dir.0, Some(&raw const overlapped)) };
            // SAFETY: Blocks in `GetOverlappedResult(..., true)` before `overlapped` or `buf` can drop.
            let _ = unsafe { GetOverlappedResult(h_dir.0, &raw const overlapped, &raw mut bytes_ret, true) };
            let valid = (bytes_ret as usize).min(buf.byte_len());
            if valid > 0
                && let Ok(parsed) = parse_file_notify_buffer(watch_dir, &buf.as_bytes()[..valid], Utc::now())
            {
                all_entries.extend(parsed);
            }
            break;
        }
    }

    all_entries.truncate(max_events);
    Ok(all_entries)
}

pub fn list_process_names() -> Result<HashMap<u32, String>, FsError> {
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` takes no pointers and returns an owned snapshot handle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| map_windows_core_err("CreateToolhelp32Snapshot", &e))?;
    let snap = OwnedHandle(snap);

    // SAFETY: `PROCESSENTRY32W` is a POD C struct; zero-initializing it and setting `dwSize` satisfies Toolhelp requirements.
    let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
    pe.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).expect("struct size fits u32");
    let mut map = HashMap::new();
    // SAFETY: `snap.0` is a valid snapshot handle and `pe.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
    if unsafe { Process32FirstW(snap.0, &raw mut pe) }.is_ok() {
        loop {
            let name = wide_buf_to_string(&pe.szExeFile);
            map.insert(pe.th32ProcessID, name);
            // SAFETY: `snap.0` is a valid snapshot handle and `pe` remains properly sized.
            if unsafe { Process32NextW(snap.0, &raw mut pe) }.is_err() {
                break;
            }
        }
    }
    Ok(map)
}

pub fn snapshot_process_io() -> Result<Vec<ProcessIoSnapshot>, FsError> {
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` takes no pointers and returns an owned snapshot handle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| map_windows_core_err("CreateToolhelp32Snapshot", &e))?;
    let snap = OwnedHandle(snap);

    // SAFETY: `PROCESSENTRY32W` is a POD C struct; zero-initializing it and setting `dwSize` satisfies Toolhelp requirements.
    let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
    pe.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).expect("struct size fits u32");
    let mut out = Vec::new();
    // SAFETY: `snap.0` is a valid snapshot handle and `pe.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
    if unsafe { Process32FirstW(snap.0, &raw mut pe) }.is_ok() {
        loop {
            let pid = pe.th32ProcessID;
            let process_name = wide_buf_to_string(&pe.szExeFile);
            let mut process_path = String::new();
            let mut counters = IoCounters::default();
            let mut access_denied = false;

            if pid != 0 {
                // SAFETY: Requests a read-only `PROCESS_QUERY_LIMITED_INFORMATION` handle for `pid` without inheritance.
                let open_res = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
                match open_res {
                    Ok(h_proc) => {
                        let h_proc = OwnedHandle(h_proc);
                        let mut path_buf = [0u16; 1024];
                        let mut path_len = u32::try_from(path_buf.len()).expect("1024 fits u32");
                        // SAFETY: `h_proc.0` is an open process handle and `path_buf` has `path_len` writable `u16` elements.
                        if unsafe {
                            QueryFullProcessImageNameW(
                                h_proc.0,
                                PROCESS_NAME_FORMAT(0),
                                PWSTR(path_buf.as_mut_ptr()),
                                &raw mut path_len,
                            )
                        }
                        .is_ok()
                        {
                            process_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
                        }
                        let mut io = IO_COUNTERS::default();
                        // SAFETY: `h_proc.0` is an open process handle and `io` is an initialized stack `IO_COUNTERS` out-struct.
                        if unsafe { GetProcessIoCounters(h_proc.0, &raw mut io) }.is_ok() {
                            counters = IoCounters {
                                read_operation_count: io.ReadOperationCount,
                                write_operation_count: io.WriteOperationCount,
                                other_operation_count: io.OtherOperationCount,
                                read_transfer_count: io.ReadTransferCount,
                                write_transfer_count: io.WriteTransferCount,
                                other_transfer_count: io.OtherTransferCount,
                            };
                        } else {
                            access_denied = true;
                        }
                    }
                    Err(_) => {
                        access_denied = true;
                    }
                }
            } else {
                access_denied = true;
            }

            out.push(ProcessIoSnapshot {
                pid,
                process_name,
                process_path,
                counters,
                access_denied,
            });

            // SAFETY: `snap.0` is a valid snapshot handle and `pe` remains properly sized.
            if unsafe { Process32NextW(snap.0, &raw mut pe) }.is_err() {
                break;
            }
        }
    }
    Ok(out)
}

fn read_cstr_at(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if offset == 0 || off >= buf.len() {
        return String::new();
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

pub fn query_disk_smart(disk_indices: &[u32]) -> Result<Vec<DiskSmartRecord>, FsError> {
    let indices: Vec<u32> = if disk_indices.is_empty() {
        (0..16).collect()
    } else {
        disk_indices.to_vec()
    };

    let mut out = Vec::new();
    let mut saw_access_denied = false;
    let mut saw_unsupported = false;

    for idx in indices {
        let dev_path = format!(r"\\.\PhysicalDrive{idx}");
        let dev_w = HSTRING::from(&dev_path);
        // SAFETY: `dev_w` is a valid physical drive path `HSTRING`; `CreateFileW` returns an owned handle on success.
        let primary_open = unsafe {
            CreateFileW(
                &dev_w,
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        };
        let handle = match primary_open {
            Ok(h) => OwnedHandle(h),
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_ACCESS_DENIED.0 {
                    // Fallback to metadata-only open for StorageDeviceProperty probe.
                    // SAFETY: `dev_w` is a valid `HSTRING`; opens metadata-only access (`dwDesiredAccess = 0`) to probe storage descriptor.
                    let fallback_open = unsafe {
                        CreateFileW(
                            &dev_w,
                            0,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            None,
                            OPEN_EXISTING,
                            FILE_FLAGS_AND_ATTRIBUTES(0),
                            None,
                        )
                    };
                    match fallback_open {
                        Ok(h) => OwnedHandle(h),
                        Err(_) => {
                            saw_access_denied = true;
                            continue;
                        }
                    }
                } else {
                    continue;
                }
            }
        };

        let mut model = String::new();
        let mut serial = String::new();
        let mut firmware = String::new();
        let mut bus_type_raw = 0i32;

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut desc_buf = AlignedBuf::zeroed(4096);
        let mut bytes_ret = 0u32;
        let query_sz = u32::try_from(size_of::<STORAGE_PROPERTY_QUERY>()).expect("struct size fits u32");
        let desc_buf_sz = u32::try_from(desc_buf.byte_len()).unwrap_or(u32::MAX);
        // SAFETY: `handle.0` is an open physical drive handle, `query` is an initialized `STORAGE_PROPERTY_QUERY`, and `desc_buf` is 8-byte aligned with 4096 writable bytes.
        if unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some((&raw const query).cast()),
                query_sz,
                Some(desc_buf.as_mut_ptr().cast()),
                desc_buf_sz,
                Some(&raw mut bytes_ret),
                None,
            )
        }
        .is_ok()
        {
            let valid = (bytes_ret as usize).min(desc_buf.byte_len());
            // SAFETY: `STORAGE_DEVICE_DESCRIPTOR` is a POD C struct populated by `IOCTL_STORAGE_QUERY_PROPERTY` within `valid` bytes.
            if let Some(desc) = unsafe { desc_buf.as_ref_with_len::<STORAGE_DEVICE_DESCRIPTOR>(valid) } {
                let desc_bytes = &desc_buf.as_bytes()[..valid];
                let vendor = read_cstr_at(desc_bytes, desc.VendorIdOffset);
                let product = read_cstr_at(desc_bytes, desc.ProductIdOffset);
                model = [vendor, product]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                serial = read_cstr_at(desc_bytes, desc.SerialNumberOffset);
                firmware = read_cstr_at(desc_bytes, desc.ProductRevisionOffset);
                bus_type_raw = desc.BusType.0;
            }
        }

        // 17 = BusTypeNvme
        if bus_type_raw == 17 {
            let addl_off = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
            let total_in = addl_off + size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
            let total_out = size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() + 512;
            let mut in_buf = AlignedBuf::zeroed(total_in);
            let mut out_buf = AlignedBuf::zeroed(total_out);
            // SAFETY: `in_buf` is zero-initialized and 8-byte aligned; `STORAGE_PROPERTY_QUERY` is a POD struct within `total_in`.
            if let Some(q) = unsafe { in_buf.as_mut::<STORAGE_PROPERTY_QUERY>() } {
                q.PropertyId = StorageDeviceProtocolSpecificProperty;
                q.QueryType = PropertyStandardQuery;
            }
            // SAFETY: `STORAGE_PROTOCOL_SPECIFIC_DATA` at `addl_off` (4-byte aligned) is a POD struct within `total_in`.
            if let Some(proto) = unsafe { in_buf.as_mut_at::<STORAGE_PROTOCOL_SPECIFIC_DATA>(addl_off) } {
                proto.ProtocolType = ProtocolTypeNvme;
                proto.DataType = 2; // NVMeDataTypeLogPage
                proto.ProtocolDataRequestValue = 2; // NVME_LOG_PAGE_HEALTH_INFO
                proto.ProtocolDataRequestSubValue = 0;
                proto.ProtocolDataOffset =
                    u32::try_from(size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>()).expect("struct size fits u32");
                proto.ProtocolDataLength = 512;
            }
            let mut ret = 0u32;
            let in_sz = u32::try_from(total_in).unwrap_or(u32::MAX);
            let out_sz = u32::try_from(total_out).unwrap_or(u32::MAX);
            // SAFETY: `handle.0` is open, `in_buf` has `total_in` initialized bytes, and `out_buf` has `total_out` writable aligned bytes.
            let nvme_res = unsafe {
                DeviceIoControl(
                    handle.0,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    Some(in_buf.as_ptr().cast()),
                    in_sz,
                    Some(out_buf.as_mut_ptr().cast()),
                    out_sz,
                    Some(&raw mut ret),
                    None,
                )
            };
            match nvme_res {
                Ok(()) => {
                    let valid = (ret as usize).min(out_buf.byte_len());
                    let proto_off = std::mem::offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
                    // SAFETY: `STORAGE_PROTOCOL_DATA_DESCRIPTOR` is a POD C struct populated by `IOCTL_STORAGE_QUERY_PROPERTY` within `valid` bytes.
                    let data_desc_opt = unsafe { out_buf.as_ref_with_len::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>(valid) };
                    if let Some(data_desc) = data_desc_opt {
                        let out_bytes = &out_buf.as_bytes()[..valid];
                        let log_start =
                            proto_off.saturating_add(data_desc.ProtocolSpecificData.ProtocolDataOffset as usize);
                        let log_end = log_start.saturating_add(512);
                        if log_end <= out_bytes.len()
                            && let Ok(nvme) = parse_nvme_health_log(&out_bytes[log_start..log_end])
                        {
                            out.extend(nvme_log_to_records(&dev_path, &model, &serial, &firmware, &nvme));
                            continue;
                        }
                    }
                }
                Err(e) => {
                    let code = (e.code().0 as u32) & 0xFFFF;
                    if code == ERROR_ACCESS_DENIED.0 {
                        saw_access_denied = true;
                    } else {
                        saw_unsupported = true;
                    }
                }
            }
        }

        // ATA SMART_RCV_DRIVE_DATA (READ_ATTRIBUTES 0xD0 + READ_THRESHOLDS 0xD1)
        let mut attr_in = SENDCMDINPARAMS {
            cBufferSize: 512,
            bDriveNumber: u8::try_from(idx & 0xFF).expect("masked byte fits u8"),
            ..Default::default()
        };
        attr_in.irDriveRegs.bFeaturesReg = u8::try_from(READ_ATTRIBUTES).expect("READ_ATTRIBUTES fits u8");
        attr_in.irDriveRegs.bSectorCountReg = 1;
        attr_in.irDriveRegs.bSectorNumberReg = 1;
        attr_in.irDriveRegs.bCylLowReg = u8::try_from(SMART_CYL_LOW).expect("SMART_CYL_LOW fits u8");
        attr_in.irDriveRegs.bCylHighReg = u8::try_from(SMART_CYL_HI).expect("SMART_CYL_HI fits u8");
        attr_in.irDriveRegs.bCommandReg = u8::try_from(SMART_CMD).expect("SMART_CMD fits u8");

        let out_sz = size_of::<SENDCMDOUTPARAMS>() + 512;
        let mut attr_out_buf = AlignedBuf::zeroed(out_sz);
        let mut ret = 0u32;
        let attr_in_sz = u32::try_from(size_of::<SENDCMDINPARAMS>()).expect("struct size fits u32");
        let attr_out_sz = u32::try_from(attr_out_buf.byte_len()).unwrap_or(u32::MAX);
        // SAFETY: `handle.0` is open, `attr_in` is an initialized `SENDCMDINPARAMS`, and `attr_out_buf` provides `out_sz` writable aligned bytes.
        let attr_res = unsafe {
            DeviceIoControl(
                handle.0,
                SMART_RCV_DRIVE_DATA,
                Some((&raw const attr_in).cast()),
                attr_in_sz,
                Some(attr_out_buf.as_mut_ptr().cast()),
                attr_out_sz,
                Some(&raw mut ret),
                None,
            )
        };
        match attr_res {
            Ok(()) if (ret as usize) >= size_of::<SENDCMDOUTPARAMS>() + 511 => {
                let offset = std::mem::offset_of!(SENDCMDOUTPARAMS, bBuffer);
                let attr_512 = &attr_out_buf.as_bytes()[offset..offset + 512];

                let mut thresh_in = attr_in;
                thresh_in.irDriveRegs.bFeaturesReg = u8::try_from(READ_THRESHOLDS).expect("READ_THRESHOLDS fits u8");
                let mut thresh_out_buf = AlignedBuf::zeroed(out_sz);
                let mut thresh_ret = 0u32;
                let thresh_out_sz = u32::try_from(thresh_out_buf.byte_len()).unwrap_or(u32::MAX);
                // SAFETY: `handle.0` is open, `thresh_in` is an initialized `SENDCMDINPARAMS`, and `thresh_out_buf` provides `out_sz` writable aligned bytes.
                let thresh_slice = unsafe {
                    DeviceIoControl(
                        handle.0,
                        SMART_RCV_DRIVE_DATA,
                        Some((&raw const thresh_in).cast()),
                        attr_in_sz,
                        Some(thresh_out_buf.as_mut_ptr().cast()),
                        thresh_out_sz,
                        Some(&raw mut thresh_ret),
                        None,
                    )
                }
                .ok()
                .filter(|_| (thresh_ret as usize) >= size_of::<SENDCMDOUTPARAMS>() + 511)
                .map(|_| &thresh_out_buf.as_bytes()[offset..offset + 512]);

                if let Ok(page) = parse_ata_smart_attributes(attr_512, thresh_slice, false) {
                    out.extend(ata_page_to_records(&dev_path, &model, &serial, &firmware, &page));
                }
            }
            Err(e) => {
                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_ACCESS_DENIED.0 {
                    saw_access_denied = true;
                } else {
                    saw_unsupported = true;
                }
            }
            _ => {
                saw_unsupported = true;
            }
        }
    }

    if out.is_empty() {
        if saw_access_denied {
            return Err(FsError::PermissionDenied(
                "S.M.A.R.T./NVMe physical drive access denied; run elevated as Administrator".to_string(),
            ));
        }
        if saw_unsupported {
            return Err(FsError::Unsupported(
                "S.M.A.R.T./NVMe health query not supported by physical drive controller".to_string(),
            ));
        }
    }
    Ok(out)
}
