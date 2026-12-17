//! SMART health monitoring for the member disks of a mounted volume.
//!
//! A background thread runs `smartctl -j -a` (from smartmontools) on every member that is a real block device, every
//! `smart=SECS` seconds (default 600; `nosmart` or `smart=0` turns it off), classifies what it finds and writes warnings
//! to the log (syslog in daemon mode) whenever a disk's state gets worse. The latest result is shown by `sfs status` and
//! `sfs smart`. SFS never removes a disk because of SMART: it tells you early, and `sfs fail` + a hot spare (or
//! `sfs rebuild`) does the replacing.
//!
//! The JSON is read with a few lookups rather than a JSON library: smartctl's output format is stable and we only need
//! half a dozen numbers.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Health { Ok, Warn, Failing, Unknown }

#[derive(Clone, Debug)]
pub struct Info { pub health: Health, pub text: String, pub polled: Instant }

static TABLE: Mutex<BTreeMap<String, Info>> = Mutex::new(BTreeMap::new());

pub fn snapshot() -> BTreeMap<String, Info> { TABLE.lock().unwrap_or_else(|e| e.into_inner()).clone() }

pub fn smartctl_path() -> String { std::env::var("SFS_SMARTCTL").unwrap_or_else(|_| "smartctl".to_string()) }

fn compact(s: &str) -> String { s.chars().filter(|c| !c.is_whitespace()).collect() }

/// The number after `"key":` (first occurrence at or after `from`).
fn num_after(s: &str, from: usize, key: &str) -> Option<(u64, usize)> {
    let pat = format!("\"{key}\":");
    let i = from + s[from..].find(&pat)? + pat.len();
    let d: String = s[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
    if d.is_empty() { None } else { Some((d.parse().ok()?, i)) }
}
/// Raw value of ATA attribute `id`.
fn ata_raw(s: &str, id: u32) -> Option<u64> {
    let i = s.find(&format!("\"id\":{id},"))?;
    let j = i + s[i..].find("\"raw\":{\"value\":")? + "\"raw\":{\"value\":".len();
    let d: String = s[j..].chars().take_while(|c| c.is_ascii_digit()).collect();
    d.parse().ok()
}

/// Classify smartctl's JSON output.
pub fn classify(json: &str) -> (Health, String) {
    let s = compact(json);
    let mut notes: Vec<String> = vec![];
    let mut worst = Health::Ok;
    let mut known = false;
    let bump = |h: Health, w: &mut Health| { if h > *w && h != Health::Unknown { *w = h; } };
    if s.contains("\"smart_status\":{\"passed\":false") { notes.push("SMART overall health check FAILED".into()); bump(Health::Failing, &mut worst); known = true; }
    else if s.contains("\"smart_status\":{\"passed\":true") { known = true; }
    for (id, what) in [(5u32, "reallocated sectors"), (197, "pending sectors"), (198, "offline-uncorrectable sectors")] {
        if let Some(v) = ata_raw(&s, id) { known = true; if v > 0 { notes.push(format!("{v} {what}")); bump(Health::Warn, &mut worst); } }
    }
    if let Some((v, _)) = num_after(&s, 0, "critical_warning") {
        known = true;
        if v != 0 { notes.push(format!("NVMe critical warning flags 0x{v:x}")); bump(Health::Failing, &mut worst); }
    }
    if let Some((v, _)) = num_after(&s, 0, "media_errors") { known = true; if v > 0 { notes.push(format!("{v} media errors")); bump(Health::Warn, &mut worst); } }
    if let Some((v, _)) = num_after(&s, 0, "percentage_used") { known = true; if v >= 90 { notes.push(format!("{v}% of the rated endurance used")); bump(Health::Warn, &mut worst); } }
    if let (Some((a, _)), Some((t, _))) = (num_after(&s, 0, "available_spare"), num_after(&s, 0, "available_spare_threshold")) {
        if t > 0 && a <= t { notes.push(format!("spare capacity {a}% at or below its threshold {t}%")); bump(Health::Failing, &mut worst); }
    }
    if !known { return (Health::Unknown, "no SMART data from this device".into()); }
    if notes.is_empty() { (Health::Ok, "healthy".into()) } else { (worst, notes.join("; ")) }
}

/// `/dev/nvme0n1p3` -> `/dev/nvme0n1`, `/dev/sda1` -> `/dev/sda`; other paths unchanged.
pub fn whole_disk(path: &str) -> String {
    let Ok(c) = std::fs::canonicalize(path) else { return path.to_string() };
    let Some(name) = c.file_name().map(|s| s.to_string_lossy().into_owned()) else { return path.to_string() };
    let sys = format!("/sys/class/block/{name}");
    if std::path::Path::new(&format!("{sys}/partition")).exists() {
        if let Ok(l) = std::fs::read_link(&sys) {
            if let Some(parent) = l.parent().and_then(|p| p.file_name()) { return format!("/dev/{}", parent.to_string_lossy()); }
        }
    }
    c.to_string_lossy().into_owned()
}

fn poll(path: &str, bin: &str) -> Info {
    let disk = whole_disk(path);
    let out = std::process::Command::new(bin).args(["-j", "-a", &disk]).output();
    let (health, text) = match out {
        Ok(o) => classify(&String::from_utf8_lossy(&o.stdout)),
        Err(e) => (Health::Unknown, format!("cannot run {bin}: {e}")),
    };
    Info { health, text, polled: Instant::now() }
}

/// Runs forever. `members()` returns the current member device paths (the list changes when a spare takes over).
pub fn run(members: impl Fn() -> Vec<String> + Send + 'static, every: Duration) {
    let bin = smartctl_path();
    let force = std::env::var("SFS_SMART_FORCE").is_ok();
    let mut warned_missing = false;
    let mut last_level: BTreeMap<String, Health> = BTreeMap::new();
    let mut last_log: BTreeMap<String, Instant> = BTreeMap::new();
    std::thread::sleep(Duration::from_secs(if force { 1 } else { 5 }));
    loop {
        for p in members() {
            let is_blk = std::fs::metadata(&p).map(|m| std::os::unix::fs::FileTypeExt::is_block_device(&m.file_type())).unwrap_or(false);
            if !is_blk && !force { continue; }
            let info = poll(&p, &bin);
            if info.health == Health::Unknown && info.text.starts_with("cannot run") {
                if !warned_missing { warned_missing = true; slog!("sfs: SMART monitoring unavailable: {} (install smartmontools)", info.text); }
                continue;
            }
            let prev = last_level.insert(p.clone(), info.health);
            let remind = last_log.get(&p).map_or(true, |t| t.elapsed() > Duration::from_secs(6 * 3600));
            match info.health {
                Health::Failing if prev != Some(Health::Failing) || remind => { slog!("sfs: SMART: {p} is FAILING: {}. Replace it soon (sfs fail / sfs rebuild).", info.text); last_log.insert(p.clone(), Instant::now()); }
                Health::Warn if prev.map_or(true, |h| h < Health::Warn) || remind => { slog!("sfs: SMART: warning for {p}: {}", info.text); last_log.insert(p.clone(), Instant::now()); }
                Health::Ok if matches!(prev, Some(Health::Warn) | Some(Health::Failing)) => slog!("sfs: SMART: {p} reports healthy again"),
                _ => {}
            }
            TABLE.lock().unwrap_or_else(|e| e.into_inner()).insert(p, info);
        }
        std::thread::sleep(every);
    }
}

pub fn report() -> String {
    let t = snapshot();
    if t.is_empty() { return "SMART: no data yet (needs smartmontools and block-device members; polled every few minutes)\n".to_string(); }
    let mut s = String::new();
    for (p, i) in t {
        let tag = match i.health { Health::Ok => "OK", Health::Warn => "WARNING", Health::Failing => "FAILING", Health::Unknown => "n/a" };
        s += &format!("  SMART {p}: {tag}: {} ({} s ago)\n", i.text, i.polled.elapsed().as_secs());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classify_cases() {
        let ok = r#"{ "smart_status": { "passed": true }, "ata_smart_attributes": { "table": [ { "id": 5, "name": "Reallocated_Sector_Ct", "raw": { "value": 0, "string": "0" } }, { "id": 197, "raw": { "value": 0 } } ] } }"#;
        assert_eq!(classify(ok).0, Health::Ok);
        let warn = ok.replace("\"id\": 197, \"raw\": { \"value\": 0 }", "\"id\": 197, \"raw\": { \"value\": 8 }");
        let (h, t) = classify(&warn); assert_eq!(h, Health::Warn); assert!(t.contains("8 pending"));
        assert_eq!(classify(r#"{"smart_status":{"passed":false}}"#).0, Health::Failing);
        let nv = r#"{"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"percentage_used":95,"media_errors":0,"available_spare":100,"available_spare_threshold":10}}"#;
        assert_eq!(classify(nv).0, Health::Warn);
        assert_eq!(classify(r#"{"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":4}}"#).0, Health::Failing);
        assert_eq!(classify("{}").0, Health::Unknown);
    }
}
