#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{TimeZone, Utc};
use fs2rust_core::{FileAttributes, FileSystemOps, FileTimestamps, FsError, MockFileSystem, PolicyContext};
use fs2rust_data::{
    AddrViewProvider, CodegenInput, CodegenTarget, CodegenTemplate, ContactFormat, CsvTableProvider, CsvViewOptions,
    EscapeMode, ExifDataViewProvider, HtmlAsTextOptions, HtmlAsTextProvider, SimpleCodeGeneratorProvider,
    TableCompareOptions, TableCompareProvider, TableInput, TabularQueryProvider, TabularQueryRequest,
    TabularQuerySource,
};
use fs2rust_ntfs::{
    AdsEntry, AlternateStreamConfig, AlternateStreamDeleteAction, AlternateStreamViewProvider, AppReadWriteConfig,
    AppReadWriteCounterProvider, DiskCountersConfig, DiskCountersProvider, DiskPerformanceRecord, DiskSmartConfig,
    DiskSmartRecord, DiskSmartViewProvider, DriveLetterAssignAction, DriveLetterConfig, DriveLetterEntry,
    DriveLetterProvider, DriveLetterRemoveAction, FileAccessErrorConfig, FileAccessErrorViewProvider,
    FileActivityConfig, FileActivityWatchProvider, FilePropertyEntry, FolderChangeAction, FolderChangeEntry,
    FolderChangesConfig, FolderChangesViewProvider, IoCounters, KernelFileRawEvent, LiveNtfsBackend,
    MountedDeviceTarget, NtfsBackend, NtfsLinkEntry, NtfsLinksConfig, NtfsLinksViewProvider, NtfsToolsConfig,
    ProcessIoSnapshot, PropertySystemConfig, PropertySystemSetAction, PropertySystemViewProvider, UsnJournalConfig,
    UsnJournalViewProvider, UsnQueryMode, UsnRecord,
};
use fs2rust_os::OsFileSystem;
use fs2rust_search::{
    BulkChangeSpec, BulkFileTimeAction, BulkFileTimePreviewProvider, FolderTimeSource, FolderTimeUpdateAction,
    FolderTimeUpdateConfig, FolderTimeUpdatePreviewProvider, FoldersReportConfig, FoldersReportProvider,
    HashFilesConfig, HashFilesProvider, SearchFilesConfig, SearchFilesProvider, ShellLinkFile, ShellLinkHeader,
    ShortcutsConfig, ShortcutsDeleteAction, ShortcutsFixAction, ShortcutsProvider, StringData, TimestampChange,
};
use guap_mcp::{ActionCommand, McpServerRegistry, PolicyMode, RollbackStore};
use guap_table::{ColumnDef, ColumnType, TableData, TableProvider, TableSchema};

#[derive(Clone)]
pub struct SuiteWiring {
    pub providers: Vec<Arc<dyn TableProvider>>,
    pub actions: Vec<Arc<dyn ActionCommand>>,
    pub rollback_store: Arc<RollbackStore>,
}

/// Create a private per-instance synthetic search fixture directory dropped when the returned guard drops.
pub fn create_synthetic_search_dir() -> anyhow::Result<tempfile::TempDir> {
    let tmp = tempfile::Builder::new().prefix("fs2rust-search-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    populate_synthetic_search_dir(tmp.path())?;
    Ok(tmp)
}

struct GuardedTableProvider {
    inner: Arc<dyn TableProvider>,
    _guard: Arc<tempfile::TempDir>,
}

impl TableProvider for GuardedTableProvider {
    fn tool_id(&self) -> &'static str {
        self.inner.tool_id()
    }

    fn description(&self) -> &'static str {
        self.inner.description()
    }

    fn schema(&self) -> TableSchema {
        self.inner.schema()
    }

    fn query(&self, req: &guap_table::TableQuery) -> Result<TableData, guap_table::TableError> {
        self.inner.query(req)
    }
}

fn populate_synthetic_search_dir(dir: &Path) -> anyhow::Result<()> {
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub)?;
    std::fs::write(dir.join("alpha.txt"), b"fs2rust synthetic search alpha\n")?;
    std::fs::write(sub.join("beta.txt"), b"fs2rust synthetic search beta\n")?;
    let lnk = build_synthetic_lnk_bytes(r"C:\Tools\fs2rust-demo.exe", r"C:\Tools", "--help");
    std::fs::write(dir.join("demo.lnk"), lnk)?;
    Ok(())
}

fn utc_timestamp(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .unwrap_or_else(Utc::now)
}

pub fn build_synthetic_lnk_bytes(target: &str, working_dir: &str, args: &str) -> Vec<u8> {
    let link = ShellLinkFile {
        header: ShellLinkHeader::default(),
        id_list: None,
        link_info: Some(fs2rust_search::LinkInfo {
            flags: 1,
            drive_type: Some(3),
            drive_serial: Some(0x1234_5678),
            volume_label: Some("SYS".to_string()),
            local_base_path: Some(target.to_string()),
            network_share_name: None,
            common_path_suffix: Some(String::new()),
        }),
        string_data: StringData {
            name: Some("FS2Rust Synthetic Shortcut".to_string()),
            relative_path: None,
            working_dir: Some(working_dir.to_string()),
            cmd_args: Some(args.to_string()),
            icon_location: None,
        },
        extra_data: Vec::new(),
    };
    link.to_bytes().unwrap_or_default()
}

pub fn build_synthetic_jpeg_exif_bytes() -> Vec<u8> {
    // Minimal valid JPEG SOI + APP1 ("Exif\0\0" + TIFF II header + 2 IFD0 ASCII tags: Make, Model) + EOI.
    let make_val = b"GUAP\0\0"; // 6 bytes (>4 -> stored at offset)
    let model_val = b"FS2RustCam\0\0"; // 12 bytes
    // TIFF layout (little-endian):
    // 0..8: "II" + 42 + offset(8)
    // 8..10: entry count = 2
    // 10..22: Tag 0x010F (Make), type 2 (ASCII), count 5, value offset 38
    // 22..34: Tag 0x0110 (Model), type 2 (ASCII), count 11, value offset 44
    // 34..38: next IFD = 0
    // 38..44: "GUAP\0\0"
    // 44..56: "FS2RustCam\0\0"
    let mut tiff = Vec::with_capacity(56);
    tiff.extend_from_slice(b"II");
    tiff.extend_from_slice(&42u16.to_le_bytes());
    tiff.extend_from_slice(&8u32.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());

    // Tag 0x010F Make
    tiff.extend_from_slice(&0x010Fu16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&5u32.to_le_bytes());
    tiff.extend_from_slice(&38u32.to_le_bytes());

    // Tag 0x0110 Model
    tiff.extend_from_slice(&0x0110u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&11u32.to_le_bytes());
    tiff.extend_from_slice(&44u32.to_le_bytes());

    tiff.extend_from_slice(&0u32.to_le_bytes());
    tiff.extend_from_slice(make_val);
    tiff.extend_from_slice(model_val);

    let app1_payload_len = 2 + 6 + tiff.len(); // length field itself (2) + "Exif\0\0" (6) + tiff
    let mut jpeg = Vec::with_capacity(2 + 2 + app1_payload_len + 2);
    jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
    jpeg.extend_from_slice(&[0xFF, 0xE1]); // APP1
    jpeg.extend_from_slice(
        &u16::try_from(app1_payload_len)
            .expect("APP1 payload fits u16")
            .to_be_bytes(),
    );
    jpeg.extend_from_slice(b"Exif\0\0");
    jpeg.extend_from_slice(&tiff);
    jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI
    jpeg
}

#[derive(Debug, Default)]
pub struct MockNtfsBackend {
    pub mounted: Mutex<Vec<(String, String)>>,
    pub deleted_ads: Mutex<Vec<String>>,
    pub set_props: Mutex<Vec<(PathBuf, String, String)>>,
    pub cleared_props: Mutex<Vec<(PathBuf, String)>>,
    prop_overrides: Mutex<HashMap<(PathBuf, String), Option<FilePropertyEntry>>>,
}

impl MockNtfsBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_sample_data() -> Self {
        Self::default()
    }
}

impl NtfsBackend for MockNtfsBackend {
    fn list_drive_letters(&self) -> Result<Vec<DriveLetterEntry>, FsError> {
        let mut entries = vec![DriveLetterEntry {
            drive_letter: r"C:\".to_string(),
            drive_type: "Fixed".to_string(),
            volume_guid: r"\\?\Volume{11111111-2222-3333-4444-555555555555}\".to_string(),
            volume_label: "System".to_string(),
            filesystem: "NTFS".to_string(),
            serial_number: "ABCD-1234".to_string(),
            total_size: Some(500_000_000_000),
            free_space: Some(250_000_000_000),
            device_target: r"\Device\HarddiskVolume3".to_string(),
            partition_scheme: "GPT".to_string(),
            connected: true,
            mounted_device_target: Some(MountedDeviceTarget::GptPartitionGuid {
                partition_guid: "{11111111-2222-3333-4444-555555555555}".to_string(),
            }),
        }];
        let mounted = self.mounted.lock().unwrap_or_else(|e| e.into_inner());
        for (mp, vol_guid) in mounted.iter() {
            if mp.eq_ignore_ascii_case(r"C:\") {
                entries[0].volume_guid = vol_guid.clone();
            } else {
                entries.push(DriveLetterEntry {
                    drive_letter: mp.clone(),
                    drive_type: "Fixed".to_string(),
                    volume_guid: vol_guid.clone(),
                    volume_label: "MockMounted".to_string(),
                    filesystem: "NTFS".to_string(),
                    serial_number: "MOCK-0001".to_string(),
                    total_size: Some(100_000_000_000),
                    free_space: Some(50_000_000_000),
                    device_target: r"\Device\HarddiskVolumeMock".to_string(),
                    partition_scheme: "GPT".to_string(),
                    connected: true,
                    mounted_device_target: None,
                });
            }
        }
        Ok(entries)
    }

    fn set_volume_mount_point(&self, mount_point: &str, volume_guid: &str) -> Result<(), FsError> {
        let mut mounted = self.mounted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, existing_guid)) = mounted.iter_mut().find(|(mp, _)| mp.eq_ignore_ascii_case(mount_point)) {
            *existing_guid = volume_guid.to_string();
        } else {
            mounted.push((mount_point.to_string(), volume_guid.to_string()));
        }
        Ok(())
    }

    fn delete_volume_mount_point(&self, mount_point: &str) -> Result<(), FsError> {
        self.mounted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(mp, _)| !mp.eq_ignore_ascii_case(mount_point));
        Ok(())
    }

    fn query_disk_counters(&self, _device_paths: &[String]) -> Result<Vec<DiskPerformanceRecord>, FsError> {
        Ok(vec![DiskPerformanceRecord {
            device: r"\\.\PhysicalDrive0".to_string(),
            storage_device_number: 0,
            storage_manager: "PartMgr".to_string(),
            read_count: 1024,
            write_count: 512,
            bytes_read: 4_194_304,
            bytes_written: 2_097_152,
            read_time_ms: 14,
            write_time_ms: 9,
            idle_time_ms: 500,
            queue_depth: 1,
            split_count: 0,
            query_time_100ns: 1_000_000,
        }])
    }

    fn capture_kernel_file_events(
        &self,
        _duration_ms: u64,
        _max_events: usize,
        include_op_end: bool,
    ) -> Result<Vec<KernelFileRawEvent>, FsError> {
        let ts = utc_timestamp(2026, 11, 24, 1, 0, 0);
        Ok(vec![KernelFileRawEvent {
            event_id: if include_op_end { 24 } else { 15 },
            pid: 4242,
            tid: 88,
            timestamp: ts,
            irp_ptr: 0xFFFF_AA00_0000_1000,
            file_object: 0xFFFF_BB00_0000_2000,
            file_key: 0x100,
            io_size: 4096,
            nt_status: if include_op_end { 0xC000_0034 } else { 0 },
            io_flags: 0,
            file_path: r"C:\Work\sample.txt".to_string(),
            process_name: "worker.exe".to_string(),
        }])
    }

    fn watch_folder_changes(
        &self,
        watch_dir: &Path,
        _recursive: bool,
        _duration_ms: u64,
        _max_events: usize,
    ) -> Result<Vec<FolderChangeEntry>, FsError> {
        let ts = utc_timestamp(2026, 11, 24, 1, 0, 0);
        Ok(vec![FolderChangeEntry {
            timestamp: ts,
            action: FolderChangeAction::Modified,
            path: "sample.txt".to_string(),
            full_path: watch_dir.join("sample.txt").to_string_lossy().into_owned(),
            old_size: Some(128),
            new_size: Some(256),
            attributes: "A".to_string(),
            extension: "txt".to_string(),
            source: "SyntheticMock".to_string(),
        }])
    }

    fn snapshot_process_io(&self) -> Result<Vec<ProcessIoSnapshot>, FsError> {
        Ok(vec![ProcessIoSnapshot {
            pid: 4242,
            process_name: "worker.exe".to_string(),
            process_path: r"C:\Apps\worker.exe".to_string(),
            counters: IoCounters {
                read_operation_count: 10,
                write_operation_count: 5,
                other_operation_count: 2,
                read_transfer_count: 8192,
                write_transfer_count: 4096,
                other_transfer_count: 512,
            },
            access_denied: false,
        }])
    }

    fn list_process_names(&self) -> Result<HashMap<u32, String>, FsError> {
        Ok(HashMap::from([(4242, "worker.exe".to_string())]))
    }

    fn query_disk_smart(&self, _disk_indices: &[u32]) -> Result<Vec<DiskSmartRecord>, FsError> {
        Ok(vec![DiskSmartRecord {
            device: r"\\.\PhysicalDrive0".to_string(),
            model: "GUAP NVMe SSD".to_string(),
            serial: "GUAP-0001".to_string(),
            firmware: "1.0".to_string(),
            bus_protocol: "NVMe".to_string(),
            attribute_id: "NVMe:Temp".to_string(),
            attribute_name: "Composite Temperature (C)".to_string(),
            current: Some(100),
            worst: Some(100),
            threshold: Some(0),
            raw_value: 36,
            raw_hex: vec![36, 0, 0, 0, 0, 0],
            health_status: "OK".to_string(),
            flags: "0x00".to_string(),
            detail_extra: serde_json::Value::String("Synthetic SMART record".to_string()),
        }])
    }

    fn enumerate_ads(
        &self,
        _target_paths: &[PathBuf],
        _recursive: bool,
        _include_default_data: bool,
    ) -> Result<Vec<AdsEntry>, FsError> {
        Ok(vec![AdsEntry {
            file_path: r"C:\Work\download.zip".to_string(),
            stream_name: ":Zone.Identifier:$DATA".to_string(),
            full_stream_path: r"C:\Work\download.zip:Zone.Identifier".to_string(),
            stream_size: 26,
            allocated_size: 26,
            resident: true,
            mft_record: Some(42),
            attributes: "-".to_string(),
            content_preview: "[ZoneTransfer]\r\nZoneId=3".to_string(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        }])
    }

    fn delete_ads(&self, full_stream_path: &str) -> Result<(), FsError> {
        self.deleted_ads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(full_stream_path.to_string());
        Ok(())
    }

    fn inspect_ntfs_links(
        &self,
        _target_paths: &[PathBuf],
        _recursive: bool,
        _include_hardlinks: bool,
    ) -> Result<Vec<NtfsLinkEntry>, FsError> {
        Ok(vec![NtfsLinkEntry {
            link_path: r"C:\Work\latest".to_string(),
            link_type: "Junction".to_string(),
            target_path: r"C:\Work\v1".to_string(),
            substitute_name: r"\??\C:\Work\v1".to_string(),
            print_name: r"C:\Work\v1".to_string(),
            is_relative: false,
            target_exists: true,
            hard_link_count: 1,
            file_id: 1001,
            reparse_tag: 0xA000_0003u32.to_le_bytes().to_vec(),
        }])
    }

    fn read_file_properties(&self, file_path: &Path) -> Result<Vec<FilePropertyEntry>, FsError> {
        let overrides = self.prop_overrides.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries = Vec::new();
        let title_key = (file_path.to_path_buf(), "system.title".to_string());
        match overrides.get(&title_key) {
            Some(Some(entry)) => entries.push(entry.clone()),
            Some(None) => {}
            None => entries.push(FilePropertyEntry {
                file_path: file_path.to_string_lossy().into_owned(),
                canonical_name: "System.Title".to_string(),
                property_key: "{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2".to_string(),
                display_name: "Title".to_string(),
                value_type: "VT_LPWSTR".to_string(),
                value: "Sample Document".to_string(),
                read_only_prop: false,
            }),
        }
        let mut extras: Vec<FilePropertyEntry> = overrides
            .iter()
            .filter_map(|((p, k), v)| {
                if p == file_path && k != "system.title" {
                    v.clone()
                } else {
                    None
                }
            })
            .collect();
        extras.sort_by(|a, b| a.canonical_name.cmp(&b.canonical_name));
        entries.extend(extras);
        Ok(entries)
    }

    fn set_file_property(
        &self,
        file_path: &Path,
        canonical_name: &str,
        value: &str,
    ) -> Result<FilePropertyEntry, FsError> {
        self.set_props.lock().unwrap_or_else(|e| e.into_inner()).push((
            file_path.to_path_buf(),
            canonical_name.to_string(),
            value.to_string(),
        ));
        let entry = FilePropertyEntry {
            file_path: file_path.to_string_lossy().into_owned(),
            canonical_name: canonical_name.to_string(),
            property_key: "{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2".to_string(),
            display_name: canonical_name.to_string(),
            value_type: "VT_LPWSTR".to_string(),
            value: value.to_string(),
            read_only_prop: false,
        };
        self.prop_overrides.lock().unwrap_or_else(|e| e.into_inner()).insert(
            (file_path.to_path_buf(), canonical_name.to_ascii_lowercase()),
            Some(entry.clone()),
        );
        Ok(entry)
    }

    fn clear_file_property(&self, file_path: &Path, canonical_name: &str) -> Result<(), FsError> {
        self.cleared_props
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((file_path.to_path_buf(), canonical_name.to_string()));
        self.prop_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((file_path.to_path_buf(), canonical_name.to_ascii_lowercase()), None);
        Ok(())
    }

    fn read_usn_journal(
        &self,
        _device_path: &str,
        _start_usn: i64,
        _reason_mask: u32,
        _max_records: usize,
        _mode: UsnQueryMode,
    ) -> Result<Vec<UsnRecord>, FsError> {
        let ts = utc_timestamp(2026, 11, 24, 1, 0, 0);
        Ok(vec![UsnRecord {
            usn: 4096,
            timestamp: ts,
            file_name: "sample.txt".to_string(),
            reason: 0x8000_0100,
            reason_flags: "FILE_CREATE|CLOSE".to_string(),
            mft_entry: 55,
            parent_mft_entry: 5,
            file_id_hex: "0x0000000000000037".to_string(),
            parent_file_id_hex: "0x0000000000000005".to_string(),
            file_attributes: 0x20,
            attributes_text: "A".to_string(),
            major_version: 2,
            minor_version: 0,
            source_info: "-".to_string(),
        }])
    }
}

fn default_codegen_template() -> CodegenTemplate {
    CodegenTemplate {
        rule_name: "rust_struct".to_string(),
        target: CodegenTarget::Rust,
        header_template: String::new(),
        body_template: "pub const {{name}}: &str = \"{{value}}\";".to_string(),
        footer_template: String::new(),
        separator: "\n".to_string(),
        escape_mode: EscapeMode::Auto,
        strict_placeholders: false,
    }
}

fn build_default_data_providers(synthetic: bool) -> Vec<Arc<dyn TableProvider>> {
    let mut providers: Vec<Arc<dyn TableProvider>> = Vec::with_capacity(7);

    if synthetic {
        let csv_bytes = b"name,size,active\nalpha.txt,128,true\nbeta.log,256,false\n";
        match CsvTableProvider::from_bytes("synthetic.csv", csv_bytes, CsvViewOptions::default()) {
            Ok(p) => providers.push(Arc::new(p)),
            Err(err) => tracing::warn!(error = %err, "failed building synthetic csv provider"),
        }

        match (
            CsvTableProvider::from_bytes(
                "left.csv",
                b"id,name,size\n1,alpha.txt,128\n2,beta.log,256\n",
                CsvViewOptions::default(),
            ),
            CsvTableProvider::from_bytes(
                "right.csv",
                b"id,name,size\n1,alpha.txt,128\n2,beta.log,512\n3,gamma.md,64\n",
                CsvViewOptions::default(),
            ),
        ) {
            (Ok(left_csv), Ok(right_csv)) => match TableCompareProvider::compare(
                TableInput::Provider(Arc::new(left_csv)),
                TableInput::Provider(Arc::new(right_csv)),
                TableCompareOptions::default(),
            ) {
                Ok(p) => providers.push(Arc::new(p)),
                Err(err) => tracing::warn!(error = %err, "failed building synthetic compare provider"),
            },
            (Err(err), _) | (_, Err(err)) => {
                tracing::warn!(error = %err, "failed parsing synthetic compare csv inputs")
            }
        }

        match TabularQueryProvider::from_source(
            TabularQuerySource::StdinBytes(csv_bytes.to_vec()),
            &TabularQueryRequest::default(),
        ) {
            Ok(p) => providers.push(Arc::new(p)),
            Err(err) => tracing::warn!(error = %err, "failed building synthetic tabular query provider"),
        }

        providers.push(Arc::new(ExifDataViewProvider::from_bytes(
            "synthetic.jpg",
            build_synthetic_jpeg_exif_bytes(),
        )));

        match SimpleCodeGeneratorProvider::from_input(
            &CodegenInput::Json {
                json_text: r#"[{"name":"SAMPLE_KEY","value":"fs2rust"}]"#.to_string(),
            },
            &default_codegen_template(),
        ) {
            Ok(p) => providers.push(Arc::new(p)),
            Err(err) => tracing::warn!(error = %err, "failed building synthetic codegen provider"),
        }

        providers.push(Arc::new(HtmlAsTextProvider::from_bytes(
            "synthetic.html",
            b"<html><head><title>FS2Rust Sample</title></head><body><h1>Hello</h1><p>Visit <a href=\"https://guap.ca/fs2rust/\">FS2Rust</a>.</p></body></html>",
            &HtmlAsTextOptions::default(),
        )));

        match AddrViewProvider::from_bytes(
            "synthetic.vcf",
            b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lovelace\r\nEMAIL:ada@example.org\r\nORG:Analytical Engine\r\nEND:VCARD\r\n",
            ContactFormat::VCard,
        ) {
            Ok(p) => providers.push(Arc::new(p)),
            Err(err) => tracing::warn!(error = %err, "failed building synthetic vcard provider"),
        }

        return providers;
    }

    let sample_csv = b"column_1,column_2\n";
    match CsvTableProvider::from_bytes("sample.csv", sample_csv, CsvViewOptions::default()) {
        Ok(p) => providers.push(Arc::new(p)),
        Err(err) => tracing::warn!(error = %err, "failed building default csv provider"),
    }

    let empty_schema = TableSchema::new(
        "sample_table",
        "Sample Table",
        vec![
            ColumnDef::new("column_1", "Column 1", ColumnType::Text),
            ColumnDef::new("column_2", "Column 2", ColumnType::Text),
        ],
    );
    let empty_table = TableData {
        schema: empty_schema,
        rows: Vec::new(),
        total_rows: 0,
    };
    match TableCompareProvider::compare(
        TableInput::TableData(empty_table.clone()),
        TableInput::TableData(empty_table),
        TableCompareOptions::default(),
    ) {
        Ok(p) => providers.push(Arc::new(p)),
        Err(err) => tracing::warn!(error = %err, "failed building default table compare provider"),
    }

    match TabularQueryProvider::from_source(
        TabularQuerySource::StdinBytes(sample_csv.to_vec()),
        &TabularQueryRequest::default(),
    ) {
        Ok(p) => providers.push(Arc::new(p)),
        Err(err) => tracing::warn!(error = %err, "failed building default tabular query provider"),
    }

    providers.push(Arc::new(ExifDataViewProvider::from_paths(Vec::new())));

    match SimpleCodeGeneratorProvider::from_input(
        &CodegenInput::Json {
            json_text: "[]".to_string(),
        },
        &default_codegen_template(),
    ) {
        Ok(p) => providers.push(Arc::new(p)),
        Err(err) => tracing::warn!(error = %err, "failed building default codegen provider"),
    }

    match HtmlAsTextProvider::from_paths(&[], &HtmlAsTextOptions::default()) {
        Ok(p) => providers.push(Arc::new(p)),
        Err(err) => tracing::warn!(error = %err, "failed building default html_as_text provider"),
    }

    providers.push(Arc::new(AddrViewProvider::from_records(Vec::new())));
    providers
}

pub fn open_rollback_store(rollback_dir: Option<PathBuf>) -> anyhow::Result<Arc<RollbackStore>> {
    match rollback_dir {
        Some(dir) => Ok(Arc::new(RollbackStore::with_dir(dir)?)),
        None => Ok(Arc::new(RollbackStore::in_memory())),
    }
}

pub fn build_suite_wiring(offline: bool, roots: Vec<PathBuf>) -> SuiteWiring {
    build_suite_wiring_with_rollback_store(offline, roots, Arc::new(RollbackStore::in_memory()))
}

pub fn build_suite_wiring_with_rollback_store(
    offline: bool,
    roots: Vec<PathBuf>,
    rollback_store: Arc<RollbackStore>,
) -> SuiteWiring {
    if offline {
        let (wiring, _, _) = build_synthetic_suite_wiring_with_mocks_and_store(rollback_store);
        return wiring;
    }

    let default_root = roots.first().cloned().unwrap_or_else(|| PathBuf::from("."));
    let os_fs: Arc<dyn FileSystemOps> = Arc::new(OsFileSystem);
    let ntfs_backend: Arc<dyn NtfsBackend> = Arc::new(LiveNtfsBackend);

    let search_cfg = SearchFilesConfig {
        roots: roots.clone(),
        max_depth: Some(4),
        ..SearchFilesConfig::default()
    };
    let bulk_spec = BulkChangeSpec::default();
    let folder_time_cfg = FolderTimeUpdateConfig {
        root: default_root.clone(),
        max_depth: Some(1),
        ..FolderTimeUpdateConfig::default()
    };
    let folders_report_cfg = FoldersReportConfig {
        root: default_root,
        depth: 1,
        ..FoldersReportConfig::default()
    };
    let shortcuts_cfg = ShortcutsConfig {
        scan_roots: roots.clone(),
        ..ShortcutsConfig::default()
    };
    let hash_cfg = HashFilesConfig::default();

    let ntfs_cfg = NtfsToolsConfig::default();
    let mut policy = ntfs_cfg.action_policy.clone();
    if !roots.is_empty() {
        policy.allowed_roots = roots;
    }

    let mut providers: Vec<Arc<dyn TableProvider>> = vec![
        // fs2rust-search (6)
        Arc::new(SearchFilesProvider::new(search_cfg)),
        Arc::new(BulkFileTimePreviewProvider::new(bulk_spec, Arc::clone(&os_fs))),
        Arc::new(FolderTimeUpdatePreviewProvider::new(
            folder_time_cfg,
            Arc::clone(&os_fs),
        )),
        Arc::new(FoldersReportProvider::new(folders_report_cfg, Arc::clone(&os_fs))),
        Arc::new(ShortcutsProvider::with_backend(shortcuts_cfg, Arc::clone(&os_fs))),
        Arc::new(HashFilesProvider::new(hash_cfg)),
        // fs2rust-ntfs (11)
        Arc::new(DriveLetterProvider::new(
            ntfs_cfg.drive_letter,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(DiskCountersProvider::new(
            ntfs_cfg.disk_counters,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FileActivityWatchProvider::new(
            ntfs_cfg.file_activity,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FolderChangesViewProvider::new(
            ntfs_cfg.folder_changes,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FileAccessErrorViewProvider::new(
            ntfs_cfg.file_access_error,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(AppReadWriteCounterProvider::new(
            ntfs_cfg.app_read_write,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(DiskSmartViewProvider::new(
            ntfs_cfg.disk_smart,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(AlternateStreamViewProvider::new(
            ntfs_cfg.alternate_stream,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(NtfsLinksViewProvider::new(
            ntfs_cfg.ntfs_links,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(PropertySystemViewProvider::new(
            ntfs_cfg.property_system,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(UsnJournalViewProvider::new(
            ntfs_cfg.usn_journal,
            Arc::clone(&ntfs_backend),
        )),
    ];
    providers.extend(build_default_data_providers(false));

    let actions: Vec<Arc<dyn ActionCommand>> = vec![
        // fs2rust-search (4)
        Arc::new(
            BulkFileTimeAction::new(Arc::clone(&os_fs))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            FolderTimeUpdateAction::new(Arc::clone(&os_fs))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            ShortcutsFixAction::new(Arc::clone(&os_fs))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            ShortcutsDeleteAction::new(os_fs)
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        // fs2rust-ntfs (4)
        Arc::new(
            DriveLetterAssignAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            DriveLetterRemoveAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            AlternateStreamDeleteAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            PropertySystemSetAction::new(ntfs_backend)
                .with_policy(policy)
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
    ];

    SuiteWiring {
        providers,
        actions,
        rollback_store,
    }
}

pub fn build_synthetic_suite_wiring() -> SuiteWiring {
    let (wiring, _, _) = build_synthetic_suite_wiring_with_mocks();
    wiring
}

pub fn build_synthetic_suite_wiring_with_mocks() -> (SuiteWiring, Arc<MockFileSystem>, Arc<MockNtfsBackend>) {
    build_synthetic_suite_wiring_with_mocks_and_store(Arc::new(RollbackStore::in_memory()))
}

pub fn build_synthetic_suite_wiring_with_mocks_and_store(
    rollback_store: Arc<RollbackStore>,
) -> (SuiteWiring, Arc<MockFileSystem>, Arc<MockNtfsBackend>) {
    let disk_root_guard = Arc::new(create_synthetic_search_dir().expect("create private synthetic search tempdir"));
    let disk_root = disk_root_guard.path().to_path_buf();
    let mock_fs = Arc::new(MockFileSystem::new());
    let ts_old = FileTimestamps {
        created: Some(utc_timestamp(2026, 1, 1, 0, 0, 0)),
        modified: Some(utc_timestamp(2026, 1, 2, 0, 0, 0)),
        accessed: Some(utc_timestamp(2026, 1, 3, 0, 0, 0)),
    };
    let ts_new = FileTimestamps {
        created: Some(utc_timestamp(2026, 1, 1, 0, 0, 0)),
        modified: Some(utc_timestamp(2026, 6, 15, 12, 0, 0)),
        accessed: Some(utc_timestamp(2026, 6, 15, 12, 0, 0)),
    };
    let attrs = FileAttributes::default();
    mock_fs.insert_dir("/mock", ts_old, attrs);
    mock_fs.insert_dir("/mock/sub", ts_old, attrs);
    mock_fs.insert_file("/mock/alpha.txt", b"hello fs2rust alpha\n".to_vec(), ts_old, attrs);
    mock_fs.insert_file("/mock/sub/beta.txt", b"hello fs2rust beta\n".to_vec(), ts_new, attrs);
    let lnk_bytes = build_synthetic_lnk_bytes(r"C:\Missing\target.exe", r"C:\Missing", "--check");
    mock_fs.insert_file("/mock/broken.lnk", lnk_bytes, ts_old, attrs);

    let fs_backend: Arc<dyn FileSystemOps> = Arc::clone(&mock_fs) as Arc<dyn FileSystemOps>;
    let ntfs_mock = Arc::new(MockNtfsBackend::with_sample_data());
    let ntfs_backend: Arc<dyn NtfsBackend> = Arc::clone(&ntfs_mock) as Arc<dyn NtfsBackend>;

    let search_cfg = SearchFilesConfig {
        roots: vec![disk_root.clone()],
        ..SearchFilesConfig::default()
    };
    let bulk_spec = BulkChangeSpec {
        targets: vec![PathBuf::from("/mock/alpha.txt")],
        modified: TimestampChange::ShiftSeconds(60),
        ..BulkChangeSpec::default()
    };
    let folder_time_cfg = FolderTimeUpdateConfig {
        root: PathBuf::from("/mock"),
        source: FolderTimeSource::NewestFileOrSubdir,
        ..FolderTimeUpdateConfig::default()
    };
    let folders_report_cfg = FoldersReportConfig {
        root: PathBuf::from("/mock"),
        depth: 2,
        ..FoldersReportConfig::default()
    };
    let shortcuts_cfg = ShortcutsConfig {
        scan_roots: vec![PathBuf::from("/mock")],
        ..ShortcutsConfig::default()
    };
    let hash_cfg = HashFilesConfig {
        targets: vec![disk_root],
        ..HashFilesConfig::default()
    };

    let sample_ts = utc_timestamp(2026, 11, 24, 1, 0, 0);
    let sample_kernel_events = vec![
        KernelFileRawEvent {
            event_id: 15,
            pid: 4242,
            tid: 1,
            timestamp: sample_ts,
            irp_ptr: 0x1000,
            file_object: 0x2000,
            file_key: 0x3000,
            io_size: 4096,
            nt_status: 0,
            io_flags: 0,
            file_path: r"C:\Work\alpha.txt".to_string(),
            process_name: "worker.exe".to_string(),
        },
        KernelFileRawEvent {
            event_id: 24,
            pid: 4242,
            tid: 1,
            timestamp: sample_ts,
            irp_ptr: 0x1000,
            file_object: 0x2000,
            file_key: 0x3000,
            io_size: 0,
            nt_status: 0xC000_0034,
            io_flags: 0,
            file_path: r"C:\Work\missing.txt".to_string(),
            process_name: "worker.exe".to_string(),
        },
    ];

    let ntfs_cfg = NtfsToolsConfig {
        drive_letter: DriveLetterConfig {
            offline_entries: ntfs_mock.list_drive_letters().ok(),
            ..DriveLetterConfig::default()
        },
        disk_counters: DiskCountersConfig {
            offline_records: ntfs_mock.query_disk_counters(&[]).ok(),
            ..DiskCountersConfig::default()
        },
        file_activity: FileActivityConfig {
            offline_events: Some(sample_kernel_events.clone()),
            ..FileActivityConfig::default()
        },
        folder_changes: FolderChangesConfig {
            offline_changes: ntfs_mock.watch_folder_changes(Path::new("/mock"), true, 0, 16).ok(),
            ..FolderChangesConfig::default()
        },
        file_access_error: FileAccessErrorConfig {
            offline_events: Some(sample_kernel_events),
            ..FileAccessErrorConfig::default()
        },
        app_read_write: AppReadWriteConfig {
            offline_t1: ntfs_mock.snapshot_process_io().ok(),
            ..AppReadWriteConfig::default()
        },
        disk_smart: DiskSmartConfig {
            offline_records: ntfs_mock.query_disk_smart(&[]).ok(),
            ..DiskSmartConfig::default()
        },
        alternate_stream: AlternateStreamConfig {
            offline_records: ntfs_mock.enumerate_ads(&[], false, false).ok(),
            ..AlternateStreamConfig::default()
        },
        ntfs_links: NtfsLinksConfig {
            offline_entries: ntfs_mock.inspect_ntfs_links(&[], false, true).ok(),
            ..NtfsLinksConfig::default()
        },
        property_system: PropertySystemConfig {
            offline_entries: ntfs_mock.read_file_properties(Path::new("/mock/alpha.txt")).ok(),
            ..PropertySystemConfig::default()
        },
        usn_journal: UsnJournalConfig {
            offline_records: ntfs_mock.read_usn_journal("C:", 0, 0, 64, UsnQueryMode::Journal).ok(),
            ..UsnJournalConfig::default()
        },
        action_policy: PolicyContext::default(),
    };
    let policy = ntfs_cfg.action_policy.clone();

    let mut providers: Vec<Arc<dyn TableProvider>> = vec![
        // fs2rust-search (6)
        Arc::new(GuardedTableProvider {
            inner: Arc::new(SearchFilesProvider::new(search_cfg)),
            _guard: Arc::clone(&disk_root_guard),
        }),
        Arc::new(BulkFileTimePreviewProvider::new(bulk_spec, Arc::clone(&fs_backend))),
        Arc::new(FolderTimeUpdatePreviewProvider::new(
            folder_time_cfg,
            Arc::clone(&fs_backend),
        )),
        Arc::new(FoldersReportProvider::new(folders_report_cfg, Arc::clone(&fs_backend))),
        Arc::new(ShortcutsProvider::with_backend(shortcuts_cfg, Arc::clone(&fs_backend))),
        Arc::new(GuardedTableProvider {
            inner: Arc::new(HashFilesProvider::new(hash_cfg)),
            _guard: disk_root_guard,
        }),
        // fs2rust-ntfs (11)
        Arc::new(DriveLetterProvider::new(
            ntfs_cfg.drive_letter,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(DiskCountersProvider::new(
            ntfs_cfg.disk_counters,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FileActivityWatchProvider::new(
            ntfs_cfg.file_activity,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FolderChangesViewProvider::new(
            ntfs_cfg.folder_changes,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(FileAccessErrorViewProvider::new(
            ntfs_cfg.file_access_error,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(AppReadWriteCounterProvider::new(
            ntfs_cfg.app_read_write,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(DiskSmartViewProvider::new(
            ntfs_cfg.disk_smart,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(AlternateStreamViewProvider::new(
            ntfs_cfg.alternate_stream,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(NtfsLinksViewProvider::new(
            ntfs_cfg.ntfs_links,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(PropertySystemViewProvider::new(
            ntfs_cfg.property_system,
            Arc::clone(&ntfs_backend),
        )),
        Arc::new(UsnJournalViewProvider::new(
            ntfs_cfg.usn_journal,
            Arc::clone(&ntfs_backend),
        )),
    ];
    providers.extend(build_default_data_providers(true));

    let actions: Vec<Arc<dyn ActionCommand>> = vec![
        // fs2rust-search (4)
        Arc::new(BulkFileTimeAction::new(Arc::clone(&fs_backend)).with_rollback_store(Arc::clone(&rollback_store))),
        Arc::new(FolderTimeUpdateAction::new(Arc::clone(&fs_backend)).with_rollback_store(Arc::clone(&rollback_store))),
        Arc::new(ShortcutsFixAction::new(Arc::clone(&fs_backend)).with_rollback_store(Arc::clone(&rollback_store))),
        Arc::new(ShortcutsDeleteAction::new(fs_backend).with_rollback_store(Arc::clone(&rollback_store))),
        // fs2rust-ntfs (4)
        Arc::new(
            DriveLetterAssignAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            DriveLetterRemoveAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            AlternateStreamDeleteAction::new(Arc::clone(&ntfs_backend))
                .with_policy(policy.clone())
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
        Arc::new(
            PropertySystemSetAction::new(ntfs_backend)
                .with_policy(policy)
                .with_rollback_store(Arc::clone(&rollback_store)),
        ),
    ];

    (
        SuiteWiring {
            providers,
            actions,
            rollback_store,
        },
        mock_fs,
        ntfs_mock,
    )
}

pub fn registry_from_wiring(policy: PolicyMode, wiring: SuiteWiring) -> McpServerRegistry {
    let mut reg = McpServerRegistry::new(policy)
        .with_server_info("fs2rust", env!("CARGO_PKG_VERSION"))
        .with_rollback_store(wiring.rollback_store);
    for provider in wiring.providers {
        reg.register_table(provider);
    }
    for action in wiring.actions {
        reg.register_action(action);
    }
    reg
}

pub fn build_fs2rust_registry_with_rollback_store(
    policy: PolicyMode,
    offline: bool,
    roots: Vec<PathBuf>,
    rollback_store: Arc<RollbackStore>,
) -> McpServerRegistry {
    let wiring = build_suite_wiring_with_rollback_store(offline, roots, rollback_store);
    registry_from_wiring(policy, wiring)
}

pub fn build_fs2rust_registry(policy: PolicyMode, offline: bool, roots: Vec<PathBuf>) -> McpServerRegistry {
    let wiring = build_suite_wiring(offline, roots);
    registry_from_wiring(policy, wiring)
}

pub fn print_tools_manifest_json(policy: PolicyMode, offline: bool, roots: Vec<PathBuf>) -> anyhow::Result<String> {
    let reg = build_fs2rust_registry(policy, offline, roots);
    Ok(serde_json::to_string_pretty(&reg.list_tools())?)
}

pub fn serve_mcp_stdio_with_rollback_dir(
    policy: PolicyMode,
    offline: bool,
    roots: Vec<PathBuf>,
    rollback_dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let rollback_store = open_rollback_store(rollback_dir)?;
    let reg = build_fs2rust_registry_with_rollback_store(policy, offline, roots, rollback_store);
    reg.serve_stdio()
}

pub fn serve_mcp_stdio(policy: PolicyMode, offline: bool, roots: Vec<PathBuf>) -> anyhow::Result<()> {
    serve_mcp_stdio_with_rollback_dir(policy, offline, roots, None)
}

#[cfg(test)]
mod tests {
    use guap_mcp::MCP_PROTOCOL_VERSION;
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn registers_all_24_tables_and_8_actions_with_32003_policy_gates() {
        let (wiring, mock_fs, ntfs_mock) = build_synthetic_suite_wiring_with_mocks();
        assert_eq!(wiring.providers.len(), 24, "expected exactly 24 TableProviders");
        assert_eq!(wiring.actions.len(), 8, "expected exactly 8 ActionCommands");
        let rollback_store = Arc::clone(&wiring.rollback_store);

        let mut reg = registry_from_wiring(PolicyMode::ReadOnlyOnly, wiring);

        // 1. initialize (2024-11-05)
        let init_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
            }))
            .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], json!(MCP_PROTOCOL_VERSION));

        // 2. notifications/initialized -> None
        let notif_resp = reg.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        assert!(notif_resp.is_none());

        // 3. ping
        let ping_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }))
            .unwrap();
        assert!(ping_resp.get("error").is_none());

        // 4. tools/list -> 24 + 8 = 32 tools with readOnlyHint/destructiveHint + dry_run/confirm_destructive
        let list_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            }))
            .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 32);

        let mut ro_count = 0usize;
        let mut mut_count = 0usize;
        for t in tools {
            let ro = t["annotations"]["readOnlyHint"].as_bool().unwrap();
            let dest = t["annotations"]["destructiveHint"].as_bool().unwrap();
            if ro {
                assert!(!dest);
                ro_count += 1;
            } else {
                assert!(dest);
                let props = &t["inputSchema"]["properties"];
                assert!(props.get("dry_run").is_some(), "missing dry_run on {}", t["name"]);
                assert!(
                    props.get("confirm_destructive").is_some(),
                    "missing confirm_destructive on {}",
                    t["name"]
                );
                mut_count += 1;
            }
        }
        assert_eq!(ro_count, 24);
        assert_eq!(mut_count, 8);

        // 5. Read-only table queries across search, ntfs, data
        for table_name in [
            "search_files",
            "drive_letter_view",
            "disk_smart_view",
            "fs2rust.data.csv_file_view",
            "fs2rust.data.exif_data_view",
        ] {
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": { "name": table_name, "arguments": {} }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "error calling {table_name}: {resp}");
            assert_eq!(resp["result"]["isError"], json!(false));
        }

        // 6. All 8 mutating actions exercised across ReadOnlyOnly, AllowMutating unconfirmed, dry_run, and apply
        let action_cases: Vec<(&str, Value)> = vec![
            (
                "bulk_file_time_apply",
                json!({ "targets": ["/mock/alpha.txt"], "set_attributes": ["ReadOnly"] }),
            ),
            (
                "folder_time_update_apply",
                json!({ "root": "/mock", "source": "newest_file_or_subdir" }),
            ),
            (
                "shortcuts_fix_target",
                json!({ "shortcut_path": "/mock/broken.lnk", "new_target": r"C:\Tools\new.exe" }),
            ),
            (
                "shortcuts_delete",
                json!({ "shortcut_paths": ["/mock/broken.lnk"], "only_if_broken": true }),
            ),
            (
                "drive_letter_assign",
                json!({
                    "mount_point": "Z:\\",
                    "volume_guid": "\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\"
                }),
            ),
            ("drive_letter_remove", json!({ "mount_point": "Z:\\" })),
            (
                "alternate_stream_delete",
                json!({ "file_path": "/mock/alpha.txt", "stream_name": "Zone.Identifier" }),
            ),
            (
                "property_system_set",
                json!({ "file_path": "/mock/alpha.txt", "canonical_name": "System.Title", "value": "Updated" }),
            ),
        ];
        assert_eq!(action_cases.len(), 8);

        // (a) ReadOnlyOnly blocks even with confirm_destructive=true
        reg.set_policy(PolicyMode::ReadOnlyOnly);
        for (name, base_args) in &action_cases {
            let mut args = base_args.clone();
            args["confirm_destructive"] = json!(true);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert_eq!(resp["error"]["code"], json!(-32003), "expected -32003 for {name}");
        }

        // (b) AllowMutating without confirm_destructive=true still returns -32003
        reg.set_policy(PolicyMode::AllowMutating);
        for (name, base_args) in &action_cases {
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": base_args }
                }))
                .unwrap();
            assert_eq!(
                resp["error"]["code"],
                json!(-32003),
                "expected -32003 without confirm_destructive for {name}"
            );
        }

        // (c) DryRunOnly allows dry_run=true without confirm_destructive and blocks dry_run=false even with confirm_destructive=true
        reg.set_policy(PolicyMode::DryRunOnly);
        for (name, base_args) in &action_cases {
            let mut preview_args = base_args.clone();
            preview_args["dry_run"] = json!(true);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 35,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": preview_args }
                }))
                .unwrap();
            assert!(
                resp.get("error").is_none(),
                "DryRunOnly preview failed for {name}: {resp}"
            );
            let body: Value = serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert!(
                body.get("rollback_snapshot").is_some(),
                "missing rollback_snapshot preview on {name}"
            );

            let mut live_args = base_args.clone();
            live_args["confirm_destructive"] = json!(true);
            live_args["dry_run"] = json!(false);
            let blocked = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 36,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": live_args }
                }))
                .unwrap();
            assert_eq!(
                blocked["error"]["code"],
                json!(-32003),
                "DryRunOnly must block live mutation for {name}"
            );
        }
        assert!(rollback_store.is_empty().unwrap());

        // (d) AllowMutating + confirm_destructive=true + dry_run=true -> succeeds with 0 mutations
        reg.set_policy(PolicyMode::AllowMutating);
        for (name, base_args) in &action_cases {
            let mut args = base_args.clone();
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(true);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 40,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "dry_run failed for {name}: {resp}");
            assert_eq!(resp["result"]["isError"], json!(false));
        }
        assert!(ntfs_mock.mounted.lock().unwrap().is_empty());
        assert!(ntfs_mock.deleted_ads.lock().unwrap().is_empty());
        assert!(ntfs_mock.set_props.lock().unwrap().is_empty());
        assert!(mock_fs.exists(Path::new("/mock/broken.lnk")));
        assert!(rollback_store.is_empty().unwrap());

        // (e) AllowMutating + confirm_destructive=true + dry_run=false -> applies on mock backends & records RollbackSnapshots
        for (name, base_args) in &action_cases {
            let mut args = base_args.clone();
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(false);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 50,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "apply failed for {name}: {resp}");
            assert_eq!(resp["result"]["isError"], json!(false));
            let body: Value = serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            let snap_id = body["rollback_snapshot"]["snapshot_id"]
                .as_str()
                .expect("applied action must return rollback_snapshot.snapshot_id");
            assert!(
                rollback_store.get(snap_id).unwrap().is_some(),
                "rollback_snapshot {snap_id} for {name} not persisted in RollbackStore"
            );
        }
        assert_eq!(rollback_store.len().unwrap(), 8);
        assert_eq!(ntfs_mock.deleted_ads.lock().unwrap().len(), 1);
        assert_eq!(ntfs_mock.set_props.lock().unwrap().len(), 1);
        assert!(!mock_fs.exists(Path::new("/mock/broken.lnk")));
    }

    #[test]
    fn synthetic_search_root_uses_private_per_instance_tempdir() {
        let dir = create_synthetic_search_dir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(root.is_dir());
        assert_ne!(
            root.file_name().and_then(|n| n.to_str()),
            Some("fs2rust_synthetic_search_root")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 private tempdir, got {mode:o}");
        }
        drop(dir);
        assert!(
            !root.exists(),
            "expected synthetic search tempdir to be cleaned up on drop"
        );
    }

    #[test]
    fn guap_rollback_round_trip_for_all_7_restorable_actions_and_irreversible_checks() {
        let (wiring, mock_fs, ntfs_mock) = build_synthetic_suite_wiring_with_mocks();
        let mut reg = registry_from_wiring(PolicyMode::AllowMutating, wiring);

        // Verify initialize advertises capabilities.experimental.guapRollback = true
        let init_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
            }))
            .unwrap();
        assert_eq!(
            init_resp["result"]["capabilities"]["experimental"]["guapRollback"],
            json!(true)
        );

        let call_tool = |reg: &McpServerRegistry, name: &str, args: Value| -> Value {
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "tools/call({name}) failed: {resp}");
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
        };

        let call_rollback = |reg: &McpServerRegistry, params: Value| -> Value {
            reg.handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "guap/rollback",
                "params": params
            }))
            .unwrap()
        };

        let vol_guid_a = r"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
        let vol_guid_b = r"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\";

        // 1. drive_letter_assign (unmapped Z:\ -> mount -> dry_run rollback -> live rollback -> unmounted)
        let assign_body = call_tool(
            &reg,
            "drive_letter_assign",
            json!({ "mount_point": "Z:\\", "volume_guid": vol_guid_a, "confirm_destructive": true }),
        );
        let assign_snap = assign_body["rollback_snapshot"].clone();
        assert_eq!(assign_snap["restorable"], json!(true));
        assert!(
            ntfs_mock
                .list_drive_letters()
                .unwrap()
                .iter()
                .any(|d| d.drive_letter == "Z:\\")
        );
        let rb_dry = call_rollback(&reg, json!({ "snapshot": assign_snap, "dry_run": true }));
        assert!(rb_dry.get("error").is_none(), "dry_run rollback error: {rb_dry}");
        assert_eq!(rb_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        assert!(
            ntfs_mock
                .list_drive_letters()
                .unwrap()
                .iter()
                .any(|d| d.drive_letter == "Z:\\"),
            "dry_run rollback must not mutate state"
        );
        let rb_live = call_rollback(
            &reg,
            json!({ "snapshot": assign_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(rb_live.get("error").is_none(), "live rollback error: {rb_live}");
        assert_eq!(rb_live["result"]["structuredContent"]["mode"], json!("rolled_back"));
        assert!(
            !ntfs_mock
                .list_drive_letters()
                .unwrap()
                .iter()
                .any(|d| d.drive_letter == "Z:\\")
        );

        // 1b. drive_letter_assign overwriting existing Y:\ mapping -> rollback restores previous vol_guid_a
        ntfs_mock.set_volume_mount_point("Y:\\", vol_guid_a).unwrap();
        let reassign_body = call_tool(
            &reg,
            "drive_letter_assign",
            json!({ "mount_point": "Y:\\", "volume_guid": vol_guid_b, "confirm_destructive": true }),
        );
        let reassign_snap = reassign_body["rollback_snapshot"].clone();
        assert_eq!(
            ntfs_mock
                .list_drive_letters()
                .unwrap()
                .into_iter()
                .find(|d| d.drive_letter == "Y:\\")
                .unwrap()
                .volume_guid,
            vol_guid_b
        );
        let rb_reassign = call_rollback(
            &reg,
            json!({ "snapshot": reassign_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(rb_reassign.get("error").is_none(), "reassign rollback: {rb_reassign}");
        assert_eq!(
            ntfs_mock
                .list_drive_letters()
                .unwrap()
                .into_iter()
                .find(|d| d.drive_letter == "Y:\\")
                .unwrap()
                .volume_guid,
            vol_guid_a
        );

        // 2. drive_letter_remove (Y:\ is mounted -> remove -> dry_run rollback -> live rollback -> remounted)
        let rem_body = call_tool(
            &reg,
            "drive_letter_remove",
            json!({ "mount_point": "Y:\\", "confirm_destructive": true }),
        );
        let rem_snap = rem_body["rollback_snapshot"].clone();
        assert_eq!(rem_snap["restorable"], json!(true));
        assert!(
            !ntfs_mock
                .list_drive_letters()
                .unwrap()
                .iter()
                .any(|d| d.drive_letter == "Y:\\")
        );
        let rb_rem_dry = call_rollback(&reg, json!({ "snapshot": rem_snap, "dry_run": true }));
        assert_eq!(rb_rem_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        assert!(
            !ntfs_mock
                .list_drive_letters()
                .unwrap()
                .iter()
                .any(|d| d.drive_letter == "Y:\\")
        );
        let rb_rem_live = call_rollback(
            &reg,
            json!({ "snapshot": rem_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(
            rb_rem_live.get("error").is_none(),
            "remove rollback error: {rb_rem_live}"
        );
        assert_eq!(
            ntfs_mock
                .list_drive_letters()
                .unwrap()
                .into_iter()
                .find(|d| d.drive_letter == "Y:\\")
                .unwrap()
                .volume_guid,
            vol_guid_a
        );

        // 2b. drive_letter_remove on unmapped Q:\ -> restorable == false -> -32602
        let unmapped_rem = call_tool(
            &reg,
            "drive_letter_remove",
            json!({ "mount_point": "Q:\\", "confirm_destructive": true }),
        );
        let unmapped_snap = unmapped_rem["rollback_snapshot"].clone();
        assert_eq!(unmapped_snap["restorable"], json!(false));
        let unmapped_err = call_rollback(
            &reg,
            json!({ "snapshot": unmapped_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert_eq!(unmapped_err["error"]["code"], json!(-32602));

        // 3a. property_system_set on existing property System.Title -> rollback restores "Sample Document"
        let prop_existing = call_tool(
            &reg,
            "property_system_set",
            json!({
                "file_path": "/mock/alpha.txt",
                "canonical_name": "System.Title",
                "value": "Changed Title",
                "confirm_destructive": true
            }),
        );
        let prop_existing_snap = prop_existing["rollback_snapshot"].clone();
        assert_eq!(prop_existing_snap["before_state"]["existed"], json!(true));
        let props_mid = ntfs_mock.read_file_properties(Path::new("/mock/alpha.txt")).unwrap();
        assert_eq!(
            props_mid
                .iter()
                .find(|p| p.canonical_name == "System.Title")
                .unwrap()
                .value,
            "Changed Title"
        );
        let rb_prop_dry = call_rollback(&reg, json!({ "snapshot": prop_existing_snap, "dry_run": true }));
        assert_eq!(rb_prop_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        let rb_prop_live = call_rollback(
            &reg,
            json!({ "snapshot": prop_existing_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(
            rb_prop_live.get("error").is_none(),
            "prop rollback error: {rb_prop_live}"
        );
        let props_restored = ntfs_mock.read_file_properties(Path::new("/mock/alpha.txt")).unwrap();
        assert_eq!(
            props_restored
                .iter()
                .find(|p| p.canonical_name == "System.Title")
                .unwrap()
                .value,
            "Sample Document"
        );

        // 3b. property_system_set on absent property System.Comment -> rollback calls clear_file_property
        let prop_new = call_tool(
            &reg,
            "property_system_set",
            json!({
                "file_path": "/mock/alpha.txt",
                "canonical_name": "System.Comment",
                "value": "New Comment",
                "confirm_destructive": true
            }),
        );
        let prop_new_snap = prop_new["rollback_snapshot"].clone();
        assert_eq!(prop_new_snap["before_state"]["existed"], json!(false));
        assert!(
            ntfs_mock
                .read_file_properties(Path::new("/mock/alpha.txt"))
                .unwrap()
                .iter()
                .any(|p| p.canonical_name == "System.Comment")
        );
        let rb_prop_new = call_rollback(
            &reg,
            json!({ "snapshot": prop_new_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(
            rb_prop_new.get("error").is_none(),
            "new prop rollback error: {rb_prop_new}"
        );
        assert!(
            !ntfs_mock
                .read_file_properties(Path::new("/mock/alpha.txt"))
                .unwrap()
                .iter()
                .any(|p| p.canonical_name == "System.Comment")
        );
        assert_eq!(ntfs_mock.cleared_props.lock().unwrap().len(), 1);

        // 4. bulk_file_time_apply (timestamps + ReadOnly + Hidden -> rollback restores baseline)
        let alpha_before = mock_fs.metadata(Path::new("/mock/alpha.txt")).unwrap();
        let bulk_body = call_tool(
            &reg,
            "bulk_file_time_apply",
            json!({
                "targets": ["/mock/alpha.txt"],
                "modified": "2027-01-01T00:00:00Z",
                "set_attributes": "RH",
                "confirm_destructive": true
            }),
        );
        let bulk_snap = bulk_body["rollback_snapshot"].clone();
        let alpha_after = mock_fs.metadata(Path::new("/mock/alpha.txt")).unwrap();
        assert!(alpha_after.attributes.read_only);
        assert!(alpha_after.attributes.hidden);
        assert_ne!(alpha_after.timestamps.modified, alpha_before.timestamps.modified);

        let rb_bulk_dry = call_rollback(&reg, json!({ "snapshot": bulk_snap, "dry_run": true }));
        assert_eq!(rb_bulk_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        assert!(
            mock_fs
                .metadata(Path::new("/mock/alpha.txt"))
                .unwrap()
                .attributes
                .read_only
        );

        let rb_bulk_live = call_rollback(
            &reg,
            json!({ "snapshot": bulk_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(
            rb_bulk_live.get("error").is_none(),
            "bulk rollback error: {rb_bulk_live}"
        );
        let alpha_restored = mock_fs.metadata(Path::new("/mock/alpha.txt")).unwrap();
        assert_eq!(alpha_restored.timestamps, alpha_before.timestamps);
        assert_eq!(alpha_restored.attributes.to_raw(), alpha_before.attributes.to_raw());

        // 5. folder_time_update_apply
        let mock_dir_before = mock_fs.metadata(Path::new("/mock")).unwrap();
        let sub_dir_before = mock_fs.metadata(Path::new("/mock/sub")).unwrap();
        let ftu_body = call_tool(
            &reg,
            "folder_time_update_apply",
            json!({ "root": "/mock", "source": "newest_file_or_subdir", "confirm_destructive": true }),
        );
        let ftu_snap = ftu_body["rollback_snapshot"].clone();
        assert_ne!(
            mock_fs.metadata(Path::new("/mock")).unwrap().timestamps.modified,
            mock_dir_before.timestamps.modified
        );
        let rb_ftu_dry = call_rollback(&reg, json!({ "snapshot": ftu_snap, "dry_run": true }));
        assert_eq!(rb_ftu_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        let rb_ftu_live = call_rollback(
            &reg,
            json!({ "snapshot": ftu_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(rb_ftu_live.get("error").is_none(), "ftu rollback error: {rb_ftu_live}");
        assert_eq!(
            mock_fs.metadata(Path::new("/mock")).unwrap().timestamps.modified,
            mock_dir_before.timestamps.modified
        );
        assert_eq!(
            mock_fs.metadata(Path::new("/mock/sub")).unwrap().timestamps.modified,
            sub_dir_before.timestamps.modified
        );

        // 6. shortcuts_fix_target
        let orig_lnk_bytes = mock_fs.read_bytes(Path::new("/mock/broken.lnk")).unwrap();
        let fix_body = call_tool(
            &reg,
            "shortcuts_fix_target",
            json!({
                "shortcut_path": "/mock/broken.lnk",
                "new_target": r"C:\Tools\repaired.exe",
                "confirm_destructive": true
            }),
        );
        let fix_snap = fix_body["rollback_snapshot"].clone();
        assert_ne!(
            mock_fs.read_bytes(Path::new("/mock/broken.lnk")).unwrap(),
            orig_lnk_bytes
        );
        let rb_fix_dry = call_rollback(&reg, json!({ "snapshot": fix_snap, "dry_run": true }));
        assert_eq!(rb_fix_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        let rb_fix_live = call_rollback(
            &reg,
            json!({ "snapshot": fix_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(rb_fix_live.get("error").is_none(), "fix rollback error: {rb_fix_live}");
        assert_eq!(
            mock_fs.read_bytes(Path::new("/mock/broken.lnk")).unwrap(),
            orig_lnk_bytes
        );

        // 7. shortcuts_delete
        let del_body = call_tool(
            &reg,
            "shortcuts_delete",
            json!({ "shortcut_paths": ["/mock/broken.lnk"], "only_if_broken": true, "confirm_destructive": true }),
        );
        let del_snap = del_body["rollback_snapshot"].clone();
        assert!(!mock_fs.exists(Path::new("/mock/broken.lnk")));
        let rb_del_dry = call_rollback(&reg, json!({ "snapshot": del_snap, "dry_run": true }));
        assert_eq!(rb_del_dry["result"]["structuredContent"]["mode"], json!("dry_run"));
        assert!(!mock_fs.exists(Path::new("/mock/broken.lnk")));
        let rb_del_live = call_rollback(
            &reg,
            json!({ "snapshot": del_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert!(
            rb_del_live.get("error").is_none(),
            "delete rollback error: {rb_del_live}"
        );
        assert!(mock_fs.exists(Path::new("/mock/broken.lnk")));
        assert_eq!(
            mock_fs.read_bytes(Path::new("/mock/broken.lnk")).unwrap(),
            orig_lnk_bytes
        );

        // 8. alternate_stream_delete -> non_restorable -> -32602
        let ads_body = call_tool(
            &reg,
            "alternate_stream_delete",
            json!({ "file_path": "/mock/alpha.txt", "stream_name": "Zone.Identifier", "confirm_destructive": true }),
        );
        let ads_snap = ads_body["rollback_snapshot"].clone();
        assert_eq!(ads_snap["restorable"], json!(false));
        let ads_err = call_rollback(
            &reg,
            json!({ "snapshot": ads_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert_eq!(ads_err["error"]["code"], json!(-32602));

        // 9. Unknown action in snapshot -> -32601
        let mut unknown_snap = del_snap.clone();
        unknown_snap["action"] = json!("nonexistent_action");
        let unknown_err = call_rollback(&reg, json!({ "snapshot": unknown_snap, "dry_run": true }));
        assert_eq!(unknown_err["error"]["code"], json!(-32601));

        // 10. Policy gates on guap/rollback: AllowMutating without confirm_destructive -> -32003
        let unconfirmed_err = call_rollback(&reg, json!({ "snapshot": del_snap, "dry_run": false }));
        assert_eq!(unconfirmed_err["error"]["code"], json!(-32003));

        // DryRunOnly allows dry_run=true and blocks dry_run=false with -32003
        reg.set_policy(PolicyMode::DryRunOnly);
        let dry_only_ok = call_rollback(&reg, json!({ "snapshot": del_snap, "dry_run": true }));
        assert!(dry_only_ok.get("error").is_none());
        let dry_only_block = call_rollback(
            &reg,
            json!({ "snapshot": del_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert_eq!(dry_only_block["error"]["code"], json!(-32003));

        // ReadOnlyOnly & forensic_lock block guap/rollback with -32003
        reg.set_policy(PolicyMode::ReadOnlyOnly);
        let ro_block = call_rollback(&reg, json!({ "snapshot": del_snap, "dry_run": true }));
        assert_eq!(ro_block["error"]["code"], json!(-32003));
        let ro_non_restorable = call_rollback(&reg, json!({ "snapshot": ads_snap, "dry_run": true }));
        assert_eq!(ro_non_restorable["error"]["code"], json!(-32003));

        let locked_reg = McpServerRegistry::new(PolicyMode::AllowMutating)
            .with_forensic_lock(true)
            .with_protected_roots(vec![PathBuf::from("/mock")]);
        let lock_block = call_rollback(
            &locked_reg,
            json!({ "snapshot": del_snap, "dry_run": false, "confirm_destructive": true }),
        );
        assert_eq!(lock_block["error"]["code"], json!(-32003));
    }

    #[test]
    fn rollback_dir_persists_snapshots_to_disk_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_rollback_store(Some(dir.path().to_path_buf())).unwrap();
        let reg =
            build_fs2rust_registry_with_rollback_store(PolicyMode::AllowMutating, true, Vec::new(), Arc::clone(&store));

        let resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "drive_letter_assign",
                    "arguments": {
                        "mount_point": "Z:\\",
                        "volume_guid": "\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\",
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert!(resp.get("error").is_none(), "unexpected error: {resp}");
        let body: Value = serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let snap_id = body["rollback_snapshot"]["snapshot_id"].as_str().unwrap();

        let disk_file = dir.path().join(format!("{snap_id}.rollback.json"));
        assert!(disk_file.is_file(), "expected rollback file at {}", disk_file.display());

        let reloaded = RollbackStore::with_dir(dir.path()).unwrap();
        let loaded_snap = reloaded.get(snap_id).unwrap().expect("snapshot must reload from disk");
        assert_eq!(loaded_snap.action, "drive_letter_assign");
        assert_eq!(loaded_snap.target, "Z:\\");
    }

    #[test]
    fn phase1c_schema_validation_accepts_string_and_array_attrs_and_preserves_32003_precedence() {
        let (wiring, mock_fs, _) = build_synthetic_suite_wiring_with_mocks();
        let mut reg = registry_from_wiring(PolicyMode::ReadOnlyOnly, wiring);

        // Policy (-32003) fires BEFORE schema (-32602) when required params are missing
        let policy_first = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "bulk_file_time_apply", "arguments": {} }
            }))
            .unwrap();
        assert_eq!(policy_first["error"]["code"], json!(-32003));

        reg.set_policy(PolicyMode::AllowMutating);
        // Missing required 'targets' -> -32602
        let missing_targets = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "bulk_file_time_apply", "arguments": { "dry_run": true } }
            }))
            .unwrap();
        assert_eq!(missing_targets["error"]["code"], json!(-32602));

        // Invalid type for set_attributes -> -32602
        let bad_attr_type = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "bulk_file_time_apply",
                    "arguments": { "targets": ["/mock/alpha.txt"], "set_attributes": 123, "dry_run": true }
                }
            }))
            .unwrap();
        assert_eq!(bad_attr_type["error"]["code"], json!(-32602));

        // Flag-string set_attributes ("RH") + array clear_attributes (["A"]) both pass schema and apply cleanly
        let ok_str = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "bulk_file_time_apply",
                    "arguments": {
                        "targets": ["/mock/alpha.txt"],
                        "set_attributes": "RH",
                        "clear_attributes": ["A"],
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert!(ok_str.get("error").is_none(), "expected string attrs to pass: {ok_str}");
        let meta = mock_fs.metadata(Path::new("/mock/alpha.txt")).unwrap();
        assert!(meta.attributes.read_only);
        assert!(meta.attributes.hidden);
    }
}
