#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use chrono::{TimeZone, Utc};
use clap::{CommandFactory, Parser};
use fs2rust_cli::{Cli, Commands, McpArgs, run_cli};
use fs2rust_mcp::build_synthetic_lnk_bytes;
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn clap_debug_assert_and_all_24_subcommands_parse() {
    Cli::command().debug_assert();

    let all_cases: &[&[&str]] = &[
        // 6 search tools (+ aliases)
        &["fs2rust", "search", "files", "--root", "."],
        &["fs2rust", "search", "bulk-time", "--target", "a.txt"],
        &["fs2rust", "search", "bulk-change", "--target", "a.txt"],
        &["fs2rust", "search", "folder-time", "--root", "."],
        &["fs2rust", "search", "report", "--root", "."],
        &["fs2rust", "search", "folders", "--root", "."],
        &["fs2rust", "search", "shortcuts", "--root", "."],
        &["fs2rust", "search", "hash", "--target", "a.txt"],
        // 11 ntfs tools (+ aliases)
        &["fs2rust", "ntfs", "drives"],
        &["fs2rust", "ntfs", "counters"],
        &["fs2rust", "ntfs", "disk-counters"],
        &["fs2rust", "ntfs", "file-watch", "--duration-ms", "100"],
        &["fs2rust", "ntfs", "file-activity", "--duration-ms", "100"],
        &["fs2rust", "ntfs", "folder-watch", "--dir", "."],
        &["fs2rust", "ntfs", "folder-changes", "--dir", "."],
        &["fs2rust", "ntfs", "access-err"],
        &["fs2rust", "ntfs", "file-errors"],
        &["fs2rust", "ntfs", "app-io"],
        &["fs2rust", "ntfs", "smart"],
        &["fs2rust", "ntfs", "ads", "--path", "a.txt"],
        &["fs2rust", "ntfs", "links", "--path", "."],
        &["fs2rust", "ntfs", "props", "--path", "a.txt"],
        &["fs2rust", "ntfs", "usn", "--volume", "C:"],
        // 7 data tools (+ aliases)
        &["fs2rust", "data", "csv", "--path", "a.csv"],
        &["fs2rust", "data", "diff", "--left", "a.csv", "--right", "b.csv"],
        &["fs2rust", "data", "compare", "--left", "a.csv", "--right", "b.csv"],
        &["fs2rust", "data", "query", "--path", "a.csv"],
        &["fs2rust", "data", "exif", "--path", "a.jpg"],
        &["fs2rust", "data", "codegen", "--json", "a.json"],
        &["fs2rust", "data", "html2text", "--path", "a.html"],
        &["fs2rust", "data", "html", "--path", "a.html"],
        &["fs2rust", "data", "addr", "--path", "a.vcf"],
        // surfaces + helpers
        &["fs2rust", "mcp", "--tools", "--allow-mutating"],
        &["fs2rust", "gui", "--iced"],
        &["fs2rust", "list"],
        &["fs2rust", "diag"],
        &["fs2rust", "export", "--all", "-o", "out_dir"],
    ];

    for argv in all_cases {
        Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
    }

    let p_mcp = Cli::try_parse_from([
        "fs2rust",
        "-y",
        "--confirm-destructive",
        "--dry-run",
        "--format",
        "json",
        "-o",
        "out.json",
        "--custody",
        "custody.json",
        "mcp",
        "--tools",
    ])
    .unwrap();
    assert!(p_mcp.allow_mutating);
    assert!(p_mcp.confirm_destructive);
    assert!(p_mcp.dry_run);
    assert!(matches!(
        p_mcp.command,
        Some(Commands::Mcp(McpArgs { tools: true, .. }))
    ));
}

#[test]
fn cli_offline_exports_and_custody_manifests_succeed() {
    let tmp = tempdir().unwrap();
    let sample_csv = tmp.path().join("sample.csv");
    fs::write(&sample_csv, "name,formula,count\nalpha,=1+1,10\nbeta,ok,20\n").unwrap();

    let out_csv = tmp.path().join("out.csv");
    let custody_json = tmp.path().join("out.custody.json");
    let cli_csv = Cli::try_parse_from([
        "fs2rust",
        "--format",
        "csv",
        "-o",
        out_csv.to_str().unwrap(),
        "--custody",
        custody_json.to_str().unwrap(),
        "data",
        "csv",
        "--path",
        sample_csv.to_str().unwrap(),
    ])
    .unwrap();
    run_cli(cli_csv).unwrap();

    let exported = fs::read_to_string(&out_csv).unwrap();
    assert!(
        exported.contains("'=1+1"),
        "expected CSV formula neutralization: {exported}"
    );
    let custody: Value = serde_json::from_str(&fs::read_to_string(&custody_json).unwrap()).unwrap();
    assert_eq!(custody["merkle_root_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(custody["merkle_root_sha512"].as_str().unwrap().len(), 128);

    // Search + Hash + Markdown export
    let hash_md = tmp.path().join("hashes.md");
    let cli_hash = Cli::try_parse_from([
        "fs2rust",
        "--format",
        "markdown",
        "--export",
        hash_md.to_str().unwrap(),
        "search",
        "hash",
        "--target",
        sample_csv.to_str().unwrap(),
    ])
    .unwrap();
    run_cli(cli_hash).unwrap();
    let md_txt = fs::read_to_string(&hash_md).unwrap();
    assert!(md_txt.contains("sample.csv"));
}

#[test]
fn cli_policy_gates_dry_run_and_tempdir_mutations_work() {
    let tmp = tempdir().unwrap();
    let target_file = tmp.path().join("mutable.txt");
    fs::write(&target_file, b"payload").unwrap();

    let lnk_file = tmp.path().join("broken.lnk");
    fs::write(
        &lnk_file,
        build_synthetic_lnk_bytes(r"C:\NonExistent\missing_app.exe", r"C:\NonExistent", ""),
    )
    .unwrap();

    let new_mtime = "2026-03-15T10:00:00Z";
    let expected_dt = Utc.with_ymd_and_hms(2026, 3, 15, 10, 0, 0).unwrap();

    // 1. Mutating without -y -> PolicyDenied (-32003)
    let denied = Cli::try_parse_from([
        "fs2rust",
        "search",
        "bulk-time",
        "--target",
        target_file.to_str().unwrap(),
        "--modified",
        new_mtime,
        "--apply",
    ])
    .unwrap();
    let err1 = run_cli(denied).unwrap_err();
    assert!(err1.to_string().contains("-32003"), "unexpected err1: {err1}");

    // 2. -y without --confirm-destructive -> still denied (-32003)
    let half = Cli::try_parse_from([
        "fs2rust",
        "-y",
        "search",
        "bulk-time",
        "--target",
        target_file.to_str().unwrap(),
        "--modified",
        new_mtime,
        "--apply",
    ])
    .unwrap();
    let err2 = run_cli(half).unwrap_err();
    assert!(err2.to_string().contains("-32003"), "unexpected err2: {err2}");

    // 3. --dry-run succeeds with zero side effects and returns rollback_snapshot preview
    let dry_out = tmp.path().join("dry.json");
    let dry = Cli::try_parse_from([
        "fs2rust",
        "--dry-run",
        "-o",
        dry_out.to_str().unwrap(),
        "search",
        "shortcuts",
        "--delete",
        lnk_file.to_str().unwrap(),
    ])
    .unwrap();
    run_cli(dry).unwrap();
    let dry_val: Value = serde_json::from_str(&fs::read_to_string(&dry_out).unwrap()).unwrap();
    assert_eq!(dry_val["mode"], json!("dry_run"));
    assert!(dry_val.get("rollback_snapshot").is_some());
    assert!(lnk_file.is_file(), "dry-run must not delete .lnk file");

    // 3b. --dry-run-only overrides -y --confirm-destructive when --dry-run is not set (-32003)
    let dry_only_blocked = Cli::try_parse_from([
        "fs2rust",
        "--dry-run-only",
        "-y",
        "--confirm-destructive",
        "search",
        "shortcuts",
        "--delete",
        lnk_file.to_str().unwrap(),
    ])
    .unwrap();
    let err_dry_only = run_cli(dry_only_blocked).unwrap_err();
    assert!(
        err_dry_only.to_string().contains("-32003"),
        "expected -32003 under --dry-run-only, got: {err_dry_only}"
    );
    assert!(lnk_file.is_file(), "--dry-run-only must not delete .lnk file");

    // 4. -y --confirm-destructive mutates tempdir target_file and deletes broken.lnk
    let apply_out = tmp.path().join("apply.json");
    let apply_time = Cli::try_parse_from([
        "fs2rust",
        "-y",
        "--confirm-destructive",
        "-o",
        apply_out.to_str().unwrap(),
        "search",
        "bulk-time",
        "--target",
        target_file.to_str().unwrap(),
        "--modified",
        new_mtime,
        "--apply",
    ])
    .unwrap();
    run_cli(apply_time).unwrap();
    let apply_val: Value = serde_json::from_str(&fs::read_to_string(&apply_out).unwrap()).unwrap();
    assert_eq!(apply_val["mode"], json!("applied"));
    assert_eq!(apply_val["succeeded"], json!(1));
    let actual_mtime: chrono::DateTime<Utc> = fs::metadata(&target_file).unwrap().modified().unwrap().into();
    assert_eq!(actual_mtime.timestamp(), expected_dt.timestamp());

    let del_lnk = Cli::try_parse_from([
        "fs2rust",
        "-y",
        "--confirm-destructive",
        "search",
        "shortcuts",
        "--delete",
        lnk_file.to_str().unwrap(),
    ])
    .unwrap();
    run_cli(del_lnk).unwrap();
    assert!(!lnk_file.exists(), "expected broken.lnk to be deleted");
}

#[test]
fn real_fs2rust_binary_e2e_help_tools_exports_and_mcp_stdio() {
    let bin = env!("CARGO_BIN_EXE_fs2rust");
    let tmp = tempdir().unwrap();

    // 1. --help
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("fs2rust"));
    assert!(help_out.contains("search"));
    assert!(help_out.contains("ntfs"));
    assert!(help_out.contains("data"));

    // 2. mcp --tools -> exact 32 tools (24 TableProviders + 8 ActionCommands)
    let tools_out = Command::new(bin)
        .args(["mcp", "--tools", "--offline"])
        .output()
        .unwrap();
    assert!(tools_out.status.success());
    let tools: Value = serde_json::from_slice(&tools_out.stdout).unwrap();
    assert_eq!(tools.as_array().unwrap().len(), 32);

    // 3. Offline domain subcommand -> JSON + custody manifest
    let sample_csv = tmp.path().join("cli.csv");
    fs::write(&sample_csv, "col_a,col_b\nx,1\ny,2\n").unwrap();
    let out_json = tmp.path().join("cli.json");
    let custody_json = tmp.path().join("cli.custody.json");
    let csv_run = Command::new(bin)
        .args([
            "--format",
            "json",
            "-o",
            out_json.to_str().unwrap(),
            "--custody",
            custody_json.to_str().unwrap(),
            "data",
            "csv",
            "--path",
            sample_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        csv_run.status.success(),
        "csv_run failed: {}",
        String::from_utf8_lossy(&csv_run.stderr)
    );
    assert!(out_json.is_file());
    assert!(custody_json.is_file());

    // 4. Policy denial when calling mutating action without -y
    let target = tmp.path().join("f.txt");
    fs::write(&target, b"abc").unwrap();
    let denied = Command::new(bin)
        .args([
            "action",
            "--id",
            "bulk_file_time_apply",
            "--args",
            &json!({ "targets": [target.to_string_lossy()] }).to_string(),
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let stderr_txt = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr_txt.contains("-32003"), "stderr: {stderr_txt}");

    // 5. Real child-process MCP stdio JSON-RPC pipe (ReadOnlyOnly)
    let mut ro_child = Command::new(bin)
        .args(["mcp", "--offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let ro_payload = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
        })
        .to_string(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "fs2rust.data.csv_file_view", "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "bulk_file_time_apply",
                "arguments": { "targets": ["/mock/alpha.txt"], "confirm_destructive": true }
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    ro_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(ro_payload.as_bytes())
        .unwrap();
    drop(ro_child.stdin.take());
    let ro_output = ro_child.wait_with_output().unwrap();
    assert!(ro_output.status.success());
    let ro_resps: Vec<Value> = String::from_utf8(ro_output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(ro_resps.len(), 4);
    assert_eq!(ro_resps[0]["result"]["protocolVersion"], json!("2024-11-05"));
    assert_eq!(ro_resps[1]["result"]["tools"].as_array().unwrap().len(), 32);
    assert_eq!(ro_resps[2]["result"]["isError"], json!(false));
    assert_eq!(ro_resps[3]["error"]["code"], json!(-32003));

    // 6. Real child-process MCP stdio JSON-RPC pipe (--allow-mutating)
    let mut mut_child = Command::new(bin)
        .args(["mcp", "--offline", "--allow-mutating"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut_payload = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "alternate_stream_delete",
                "arguments": { "file_path": "/mock/alpha.txt", "stream_name": "Zone.Identifier" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "alternate_stream_delete",
                "arguments": {
                    "file_path": "/mock/alpha.txt",
                    "stream_name": "Zone.Identifier",
                    "confirm_destructive": true,
                    "dry_run": false
                }
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    mut_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(mut_payload.as_bytes())
        .unwrap();
    drop(mut_child.stdin.take());
    let mut_output = mut_child.wait_with_output().unwrap();
    assert!(mut_output.status.success());
    let mut_resps: Vec<Value> = String::from_utf8(mut_output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(mut_resps.len(), 2);
    assert_eq!(mut_resps[0]["error"]["code"], json!(-32003));
    assert_eq!(mut_resps[1]["result"]["isError"], json!(false));
}

#[test]
fn cli_folder_time_apply_without_max_depth_passes_schema_validation() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("ftu_root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let child_file = sub.join("newest.txt");
    fs::write(&child_file, b"hello").unwrap();

    let expected_dt = Utc.with_ymd_and_hms(2025, 11, 10, 8, 30, 0).unwrap();
    let older_dt = Utc.with_ymd_and_hms(2022, 1, 1, 0, 0, 0).unwrap();
    let os_fs = fs2rust_core::OsFileSystem;
    use fs2rust_core::FileSystemOps;
    os_fs
        .set_timestamps(
            &child_file,
            &fs2rust_core::FileTimestamps {
                modified: Some(expected_dt),
                ..Default::default()
            },
        )
        .unwrap();
    os_fs
        .set_timestamps(
            &sub,
            &fs2rust_core::FileTimestamps {
                modified: Some(older_dt),
                ..Default::default()
            },
        )
        .unwrap();

    let out_json = tmp.path().join("ftu_out.json");
    let cli = Cli::try_parse_from([
        "fs2rust",
        "-y",
        "--confirm-destructive",
        "-o",
        out_json.to_str().unwrap(),
        "search",
        "folder-time",
        "--root",
        root.to_str().unwrap(),
        "--apply",
    ])
    .unwrap();
    run_cli(cli).unwrap();

    let body: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(body["mode"], json!("applied"));
    let sub_mtime: chrono::DateTime<Utc> = fs::metadata(&sub).unwrap().modified().unwrap().into();
    assert_eq!(sub_mtime.timestamp(), expected_dt.timestamp());
}

#[test]
fn metadata_smithery_and_mcp_json_match_live_32_tool_registry() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();

    // 1. Live MCP registry via JSON-RPC tools/list across all PolicyModes
    let mut live_tools: BTreeMap<String, bool> = BTreeMap::new();
    for mode in [
        guap_mcp::PolicyMode::ReadOnlyOnly,
        guap_mcp::PolicyMode::AllowMutating,
        guap_mcp::PolicyMode::DryRunOnly,
    ] {
        let reg = fs2rust_mcp::build_fs2rust_registry(mode, true, Vec::new());
        let list_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            }))
            .expect("tools/list response");
        let live_tools_arr = list_resp["result"]["tools"].as_array().expect("result.tools array");
        assert_eq!(live_tools_arr.len(), 32);

        let mut mode_tools: BTreeMap<String, bool> = BTreeMap::new();
        for tool in live_tools_arr {
            let name = tool["name"].as_str().unwrap().to_string();
            let ro = tool["annotations"]["readOnlyHint"].as_bool().unwrap();
            let dest = tool["annotations"]["destructiveHint"].as_bool().unwrap();
            assert_ne!(ro, dest, "inconsistent hints for {name}");
            assert!(mode_tools.insert(name, !ro).is_none(), "duplicate live tool");
        }
        assert_eq!(mode_tools.values().filter(|&&m| !m).count(), 24);
        assert_eq!(mode_tools.values().filter(|&&m| m).count(), 8);
        if live_tools.is_empty() {
            live_tools = mode_tools;
        } else {
            assert_eq!(live_tools, mode_tools, "tool set varied by PolicyMode");
        }
    }

    // 2. metadata.json
    let metadata_raw = fs::read_to_string(workspace_root.join("metadata.json")).unwrap();
    let metadata: Value = serde_json::from_str(&metadata_raw).unwrap();
    assert_eq!(metadata["mcp_tools_count"], json!(32));
    let meta_arr = metadata["tools"].as_array().unwrap();
    assert_eq!(meta_arr.len(), 32);

    let mut meta_tools: BTreeMap<String, (bool, String)> = BTreeMap::new();
    for entry in meta_arr {
        let id = entry["id"].as_str().unwrap().to_string();
        let ro = entry["readOnly"].as_bool().unwrap();
        let is_mut = entry["is_mutating"].as_bool().unwrap();
        assert_ne!(ro, is_mut, "inconsistent readOnly/is_mutating for {id}");
        let summary = entry["summary"].as_str().unwrap().to_string();
        assert!(
            meta_tools.insert(id, (is_mut, summary)).is_none(),
            "duplicate metadata tool"
        );
    }
    let live_mut_map: BTreeMap<String, bool> = meta_tools.iter().map(|(k, (m, _))| (k.clone(), *m)).collect();
    assert_eq!(live_tools, live_mut_map, "live registry vs metadata.json mismatch");

    // 3. smithery.yaml
    let smithery_raw = fs::read_to_string(workspace_root.join("smithery.yaml")).unwrap();
    let mut smithery_desc = None;
    let mut entrypoint_cmd = None;
    let mut entrypoint_args: Vec<String> = Vec::new();
    let mut build_crate = None;
    let mut section = "";
    let mut in_args = false;
    let mut smithery_tools: BTreeMap<String, String> = BTreeMap::new();
    let mut cur_name: Option<String> = None;

    for raw_line in smithery_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && trimmed.ends_with(':') {
            section = trimmed.trim_end_matches(':');
            in_args = false;
            continue;
        }
        if section.is_empty() {
            if let Some(val) = trimmed.strip_prefix("description:") {
                smithery_desc = Some(val.trim().trim_matches('"').to_string());
            }
            continue;
        }
        if section == "entrypoint" {
            if let Some(val) = trimmed.strip_prefix("command:") {
                entrypoint_cmd = Some(val.trim().trim_matches('"').to_string());
                in_args = false;
            } else if trimmed == "args:" {
                in_args = true;
            } else if in_args && let Some(arg) = trimmed.strip_prefix("- ") {
                entrypoint_args.push(arg.trim().trim_matches('"').to_string());
            }
        } else if section == "build" {
            if let Some(val) = trimmed.strip_prefix("crate:") {
                build_crate = Some(val.trim().trim_matches('"').to_string());
            }
        } else if section == "tools" {
            if let Some(name) = trimmed.strip_prefix("- name:") {
                cur_name = Some(name.trim().trim_matches('"').to_string());
            } else if let Some(desc) = trimmed.strip_prefix("description:") {
                let name = cur_name.take().expect("smithery description without preceding - name");
                let clean_desc = desc.trim().trim_matches('"').to_string();
                assert!(
                    smithery_tools.insert(name, clean_desc).is_none(),
                    "duplicate tool in smithery.yaml"
                );
            }
        }
    }
    assert!(
        cur_name.is_none(),
        "dangling tool entry in smithery.yaml without description"
    );
    assert!(
        smithery_desc.as_deref().is_some_and(|d| d.starts_with("32-tool")),
        "expected 32-tool description in smithery.yaml, got {smithery_desc:?}"
    );
    assert_eq!(entrypoint_cmd.as_deref(), Some("fs2rust"));
    assert_eq!(entrypoint_args, vec!["mcp".to_string()]);
    assert_eq!(build_crate.as_deref(), Some("fs2rust-cli"));
    assert_eq!(smithery_tools.len(), 32);

    let smithery_ids: BTreeSet<String> = smithery_tools.keys().cloned().collect();
    let live_ids: BTreeSet<String> = live_tools.keys().cloned().collect();
    assert_eq!(smithery_ids, live_ids, "smithery.yaml vs live MCP registry mismatch");

    for (id, (is_mut, meta_summary)) in &meta_tools {
        if *is_mut {
            assert_eq!(
                smithery_tools.get(id).map(String::as_str),
                Some(meta_summary.as_str()),
                "mutating tool description mismatch in smithery.yaml for {id}"
            );
        }
    }

    // 4. mcp.json
    let mcp_raw = fs::read_to_string(workspace_root.join("mcp.json")).unwrap();
    let mcp_json: Value = serde_json::from_str(&mcp_raw).unwrap();
    let server = &mcp_json["mcpServers"]["fs2rust"];
    assert_eq!(server["command"], json!("fs2rust"));
    assert_eq!(server["args"], json!(["mcp"]));
}

#[test]
fn cli_export_all_respects_offline_flag_and_folder_time_validates_source() {
    let bin = env!("CARGO_BIN_EXE_fs2rust");
    let tmp = tempdir().unwrap();

    // 1. --offline export --all emits all 24 synthetic tables + custody manifest
    let offline_dir = tmp.path().join("offline_bundle");
    let offline_run = Command::new(bin)
        .args([
            "--offline",
            "--format",
            "json",
            "-o",
            offline_dir.to_str().unwrap(),
            "export",
            "--all",
        ])
        .output()
        .unwrap();
    assert!(
        offline_run.status.success(),
        "offline export failed: {}",
        String::from_utf8_lossy(&offline_run.stderr)
    );
    let offline_addr = fs::read_to_string(offline_dir.join("fs2rust_data_addr_view.json")).unwrap();
    assert!(offline_addr.contains("Ada Lovelace"));
    assert!(offline_dir.join("custody_manifest.json").is_file());

    // 2. Live export --all (without --offline) must NOT inject synthetic mock fixtures
    let work_dir = tmp.path().join("empty_cwd");
    fs::create_dir_all(&work_dir).unwrap();
    let live_dir = tmp.path().join("live_bundle");
    let live_run = Command::new(bin)
        .current_dir(&work_dir)
        .args(["--format", "json", "-o", live_dir.to_str().unwrap(), "export", "--all"])
        .output()
        .unwrap();
    assert!(
        live_run.status.success(),
        "live export failed: {}",
        String::from_utf8_lossy(&live_run.stderr)
    );
    let live_addr = fs::read_to_string(live_dir.join("fs2rust_data_addr_view.json")).unwrap();
    assert!(
        !live_addr.contains("Ada Lovelace"),
        "live export --all leaked synthetic fixture data: {live_addr}"
    );
    assert!(live_dir.join("custody_manifest.json").is_file());

    // 3. Invalid --source in folder-time preview is rejected
    let bad_source = Cli::try_parse_from([
        "fs2rust",
        "search",
        "folder-time",
        "--root",
        work_dir.to_str().unwrap(),
        "--source",
        "invalid_mode",
    ])
    .unwrap();
    let err = run_cli(bad_source).unwrap_err();
    assert!(
        err.to_string().contains("invalid --source"),
        "unexpected error for invalid --source: {err}"
    );
}

#[test]
fn cli_mcp_parses_rollback_dir_flag() {
    let parsed = Cli::try_parse_from([
        "fs2rust",
        "mcp",
        "--allow-mutating",
        "--rollback-dir",
        "/tmp/fs2rust-rb",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        Some(Commands::Mcp(McpArgs {
            tools: false,
            allow_mutating: true,
            rollback_dir: Some(ref p),
        })) if p == &std::path::PathBuf::from("/tmp/fs2rust-rb")
    ));
}
