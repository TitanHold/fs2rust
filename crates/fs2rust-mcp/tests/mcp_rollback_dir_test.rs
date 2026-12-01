#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

#[test]
fn fs2rust_mcp_binary_supports_rollback_dir_cli_flag() {
    let bin = env!("CARGO_BIN_EXE_fs2rust-mcp");
    let dir = tempfile::tempdir().unwrap();

    let mut child = Command::new(bin)
        .args([
            "--offline",
            "--allow-mutating",
            "--rollback-dir",
            dir.path().to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let payload = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
        })
        .to_string(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "drive_letter_assign",
                "arguments": {
                    "mount_point": "Z:\\",
                    "volume_guid": "\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\",
                    "confirm_destructive": true
                }
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "fs2rust-mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let resps: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(resps.len(), 2);
    assert_eq!(
        resps[0]["result"]["capabilities"]["experimental"]["guapRollback"],
        json!(true)
    );
    let body: Value = serde_json::from_str(resps[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let snap_id = body["rollback_snapshot"]["snapshot_id"].as_str().unwrap();
    let disk_file = dir.path().join(format!("{snap_id}.rollback.json"));
    assert!(
        disk_file.is_file(),
        "expected persisted snapshot at {}",
        disk_file.display()
    );
}
