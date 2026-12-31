#![forbid(unsafe_code)]

use chrono::Utc;
use fs2rust_ntfs::aligned_buf::AlignedBuf;
use fs2rust_ntfs::{
    apply_mft_usa_fixup, decode_ntstatus, parse_ata_smart_attributes, parse_ata_smart_thresholds,
    parse_disk_performance, parse_file_notify_buffer, parse_io_counters, parse_kernel_file_wire_record,
    parse_kernel_file_wire_stream, parse_mft_file_record_ads, parse_mounted_device_value, parse_nvme_health_log,
    parse_reparse_data_buffer, parse_serialized_property_storage, parse_usn_ioctl_buffer, parse_usn_journal_stream,
};
use proptest::prelude::*;
use std::path::Path;

proptest! {
    #[test]
    fn ntfs_decoders_never_panic_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
        offset in 0usize..512,
        is_dir in any::<bool>(),
        code in any::<u32>(),
    ) {
        let _ = parse_disk_performance("C:", &bytes);
        let _ = parse_file_notify_buffer(Path::new("C:\\watch"), &bytes, Utc::now());
        let _ = parse_reparse_data_buffer(&bytes, is_dir);
        let _ = parse_usn_ioctl_buffer(&bytes);
        let _ = parse_usn_journal_stream(&bytes);
        let _ = parse_kernel_file_wire_record(&bytes);
        let _ = parse_kernel_file_wire_stream(&bytes);
        let _ = parse_io_counters(&bytes);
        let _ = parse_ata_smart_attributes(&bytes, None, false);
        let _ = parse_ata_smart_thresholds(&bytes, false);
        let _ = parse_nvme_health_log(&bytes);
        let _ = parse_mft_file_record_ads(&bytes);
        let _ = parse_mounted_device_value(&bytes);
        let _ = parse_serialized_property_storage(&bytes);
        let _ = apply_mft_usa_fixup(&bytes);
        let _ = decode_ntstatus(code);

        let mut buf = AlignedBuf::zeroed(bytes.len());
        buf.as_bytes_mut().copy_from_slice(&bytes);
        assert_eq!(buf.as_bytes(), bytes.as_slice());
        let _ = buf.read_pod::<u64>(offset);
        let _ = buf.read_pod_slice::<u32>(offset, 4);
        let _ = buf.read_utf16_nul(offset);
    }
}
