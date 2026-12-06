use std::process::Command;

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_trafikci");
const CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/config.example.toml"
);

#[test]
fn demo_once_produces_rates_and_planned_limits_without_root() {
    let output = Command::new(BIN)
        .args([
            "--demo",
            "--json",
            "--once",
            "--interval-ms",
            "100",
            "--config",
            CONFIG,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body = String::from_utf8(output.stdout).unwrap();
    assert_eq!(body.lines().count(), 1);
    let snapshot: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(snapshot["source"], "demo");
    assert!(snapshot["interval_ms"].as_u64().unwrap() >= 100);
    let processes = snapshot["processes"].as_array().unwrap();
    assert_eq!(processes.len(), 3);
    assert!(processes[0]["rx_bytes_per_sec"].as_u64().unwrap() > 0);
    assert_eq!(processes[0]["planned_egress_bytes_per_sec"], 250_000);
    assert_eq!(processes[1]["comm"], "Discord");
    assert!(processes[1]["planned_egress_bytes_per_sec"].is_null());
}

#[test]
fn demo_stream_stops_after_requested_samples() {
    let output = Command::new(BIN)
        .args([
            "--demo",
            "--json",
            "--samples",
            "2",
            "--interval-ms",
            "100",
            "--config",
            CONFIG,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let body = String::from_utf8(output.stdout).unwrap();
    let totals: Vec<_> = body
        .lines()
        .map(|line| {
            let snapshot: Value = serde_json::from_str(line).unwrap();
            snapshot["processes"][0]["rx_bytes"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(totals.len(), 2);
    assert!(totals[1] > totals[0]);
}
