# Changelog

All notable changes to `fs2rust` will be documented in this file.
Releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Win32 Desktop UI Removal**: Retired `fs2rust-win32` and `guap-gui-win32` dependencies; consolidated desktop UI onto `fs2rust-iced` (`iced 0.14` with `tiny-skia` software rendering). Preserved `fs2rust-os` and `fs2rust-ntfs` Win32 OS/FFI backends.

### Added & Changed
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).
- **Schema Parity, `guap/rollback` & Mid-Flight Batch Recovery**:
  - Added `--rollback-dir <PATH>` on `fs2rust-mcp` for persistent `*.rollback.json` receipts, advertised `capabilities.experimental.guapRollback = true`, and enforced `-32003` policy precedence ahead of `-32602` JSON Schema validation.
  - Aligned `bulk_file_time_apply` schemas so `set_attributes` and `clear_attributes` accept both flag strings and string arrays (`["array", "string"]`), and fixed `fs2rust-cli` `folder_time_update_apply` dispatch to omit unset `max_depth` (`null`) fields.
  - Implemented **7** compensating `ActionCommand::rollback()` handlers (`bulk_file_time_apply`, `folder_time_update_apply`, `shortcuts_fix_target`, `shortcuts_delete`, `drive_letter_assign`, `drive_letter_remove`, `property_system_set`), while **1** irreversible action (`alternate_stream_delete`) emits `restorable: false` snapshots.
  - Added automatic reverse-order **mid-flight batch rollback on partial failure** in `shortcuts_delete`, `bulk_file_time_apply`, and `folder_time_update_apply`.
- **Automated Security Scanning & Policy G10 Releases**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4>`) tags with protected `release-approval` environments.

## [0.1.0] - 2026-11-24
### Added
- Initial 9-crate workspace release covering all 24 tools across `fs2rust-search` (6), `fs2rust-ntfs` (11), and `fs2rust-data` (7).
- `fs2rust-core`: Shared errors, `FileSystemOps` abstraction, `PolicyContext` path/mutation guards, FILETIME decoders, wildcard matcher, and stderr `tracing` setup.
- `fs2rust-report`: `guap-export` integration across all 7 formats plus CSV formula neutralization and SHA-256/512 Merkle chain-of-custody manifests.
- `fs2rust-mcp`: JSON-RPC 2.0 (`2024-11-05`) stdio server registering all 24 `TableProvider`s and 8 mutating `ActionCommand`s with `-32003` policy gates.
- `fs2rust-cli` and `fs2rust-iced`: Unified CLI (`fs2rust`) and cross-platform Iced (`0.14`) desktop console (originally also shipped with `fs2rust-win32`, removed in Unreleased).
