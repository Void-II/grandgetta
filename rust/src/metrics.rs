//! Scale metrics: lock-free counters only (no per-request allocation,
//! no user tracking). Exposed at GET /api/metrics (admin auth).
use std::sync::atomic::{AtomicU64, Ordering};

pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
pub static SHED: AtomicU64 = AtomicU64::new(0);
pub static IN_FLIGHT: AtomicU64 = AtomicU64::new(0);
pub static LATENCY_US_SUM: AtomicU64 = AtomicU64::new(0);
pub static LATENCY_US_MAX: AtomicU64 = AtomicU64::new(0);
pub static WORKERS: AtomicU64 = AtomicU64::new(0);
pub static QUEUE_CAP: AtomicU64 = AtomicU64::new(0);

pub fn begin() { IN_FLIGHT.fetch_add(1, Ordering::Relaxed); }
pub fn finish(elapsed_us: u64) {
    IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    LATENCY_US_SUM.fetch_add(elapsed_us, Ordering::Relaxed);
    LATENCY_US_MAX.fetch_max(elapsed_us, Ordering::Relaxed);
}
pub fn shed() { SHED.fetch_add(1, Ordering::Relaxed); }

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

pub fn json(uptime_secs: u64) -> String {
    let req = REQUESTS.load(Ordering::Relaxed);
    let avg_us = LATENCY_US_SUM.load(Ordering::Relaxed).checked_div(req).unwrap_or(0);
    format!("{{\"ok\":true,\"requests\":{req},\"shed_503\":{},\"in_flight\":{},\
\"workers\":{},\"queue_cap\":{},\"latency_avg_us\":{avg_us},\"latency_max_us\":{},\
\"rss_kb\":{},\"uptime_secs\":{uptime_secs}}}",
        SHED.load(Ordering::Relaxed), IN_FLIGHT.load(Ordering::Relaxed),
        WORKERS.load(Ordering::Relaxed), QUEUE_CAP.load(Ordering::Relaxed),
        LATENCY_US_MAX.load(Ordering::Relaxed), rss_kb())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_render() {
        begin(); finish(120); shed();
        let j = json(7);
        assert!(j.contains("\"requests\":"), "{j}");
        assert!(j.contains("\"uptime_secs\":7"), "{j}");
        assert!(j.contains("\"rss_kb\":"), "{j}");
    }
}
