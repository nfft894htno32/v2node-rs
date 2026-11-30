//! Host telemetry for Xboard panel status reporting (read from /proc on Linux).

use parking_lot::Mutex;
use serde_json::{Value, json};

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn meminfo_kb(key: &str) -> u64 {
    read("/proc/meminfo")
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn memory() -> (u64, u64) {
    let total = meminfo_kb("MemTotal:") * 1024;
    let available = meminfo_kb("MemAvailable:") * 1024;
    (total, available)
}

fn meminfo(key: &str) -> u64 {
    meminfo_kb(key) * 1024
}

/// CPU busy percentage since the previous call (Linux /proc/stat).
pub fn cpu_percent(prev: &Mutex<Option<(u64, u64)>>) -> f64 {
    let line = read("/proc/stat");
    let Some(cpu) = line.lines().next() else {
        return 0.0;
    };
    let v: Vec<u64> = cpu
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 4 {
        return 0.0;
    }
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    let total: u64 = v.iter().sum();
    let mut prev = prev.lock();
    let pct = match *prev {
        Some((pt, pi)) if total > pt => {
            let dt = (total - pt) as f64;
            let di = idle.saturating_sub(pi) as f64;
            ((dt - di) / dt * 100.0).clamp(0.0, 100.0)
        }
        _ => 0.0,
    };
    *prev = Some((total, idle));
    pct
}

fn disk_root() -> (u64, u64) {
    #[cfg(unix)]
    {
        // SAFETY: statvfs fills the struct for a valid C path.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let path = b"/\0";
        if unsafe { libc::statvfs(path.as_ptr().cast(), &mut st) } == 0 {
            let frsize = st.f_frsize as u64;
            let total = st.f_blocks as u64 * frsize;
            let free = st.f_bavail as u64 * frsize;
            return (total, total.saturating_sub(free));
        }
    }
    (0, 0)
}

/// Xboard `status` body: cpu %, mem/swap/disk totals and usage in bytes.
pub fn xboard_status(cpu_prev: &Mutex<Option<(u64, u64)>>) -> Value {
    let (mem_total, mem_avail) = memory();
    let swap_total = meminfo("SwapTotal:");
    let swap_free = meminfo("SwapFree:");
    let (disk_total, disk_used) = disk_root();
    json!({
        "cpu": (cpu_percent(cpu_prev) * 100.0).round() / 100.0,
        "mem": {"total": mem_total, "used": mem_total.saturating_sub(mem_avail)},
        "swap": {"total": swap_total, "used": swap_total.saturating_sub(swap_free)},
        "disk": {"total": disk_total, "used": disk_used},
    })
}
