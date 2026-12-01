//! Memory observability: where the process's memory is, and why.
//!
//! Three layers answer three different questions:
//!
//! * **process / host** (`/proc`, cgroup): how big is the process, how much of
//!   it is anonymous heap, how much is backed by transparent huge pages, and is
//!   the kernel under memory pressure or killing processes?
//! * **allocator** (jemalloc): of the resident heap, how much is live
//!   (`allocated`), how much is slab or extent slack (`active`), and how much is
//!   freed memory the allocator has not returned yet (`dirty`, `resident`)?
//! * **component**: which in-memory structures hold how many entries, as
//!   reported by the probes registered through [`shitspeak_core::memory`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use shitspeak_core::memory::{self, ComponentMemory};
use shitspeak_s2s::status::PrometheusSample;

/// `(name, help, type)` for every family this module emits.
pub(crate) const MEMORY_METRIC_HEADERS: [(&str, &str, &str); 17] = [
    (
        "shitspeak_process_memory_bytes",
        "Process memory by kind, from /proc/self (rss_anon, rss_file, rss_shmem, swap, hwm, anon_huge, vm_size, vm_data).",
        "gauge",
    ),
    (
        "shitspeak_process_threads",
        "Number of OS threads in the process.",
        "gauge",
    ),
    (
        "shitspeak_process_open_fds",
        "Number of open file descriptors.",
        "gauge",
    ),
    (
        "shitspeak_host_memory_bytes",
        "Host memory by kind, from /proc/meminfo.",
        "gauge",
    ),
    (
        "shitspeak_host_memory_events_total",
        "Host memory event counters from /proc/vmstat (oom_kill, thp_*, pgmajfault, swap_in, swap_out).",
        "counter",
    ),
    (
        "shitspeak_host_memory_pressure_ratio",
        "Share of time tasks stalled on memory (PSI), by scope (some/full) and window seconds.",
        "gauge",
    ),
    (
        "shitspeak_host_memory_pressure_stall_seconds_total",
        "Cumulative memory stall time (PSI), by scope (some/full).",
        "counter",
    ),
    (
        "shitspeak_host_thp_info",
        "Transparent huge page policy of the host (always on the labels).",
        "gauge",
    ),
    (
        "shitspeak_cgroup_memory_bytes",
        "Memory of the process's cgroup (v2), by kind (current, max, high, swap_current).",
        "gauge",
    ),
    (
        "shitspeak_cgroup_memory_events_total",
        "Cgroup memory.events counters (low, high, max, oom, oom_kill).",
        "counter",
    ),
    (
        "shitspeak_allocator_info",
        "Allocator identity and its purge configuration, on labels.",
        "gauge",
    ),
    (
        "shitspeak_allocator_memory_bytes",
        "Allocator memory by kind. allocated=live bytes, active=pages holding live data, resident=pages the allocator keeps resident, mapped, retained=address space kept, dirty/muzzy=freed pages not yet returned, metadata.",
        "gauge",
    ),
    (
        "shitspeak_allocator_purge_total",
        "Allocator purge activity (dirty/muzzy purge runs and purged pages).",
        "counter",
    ),
    (
        "shitspeak_allocator_size_class_bytes",
        "Per size class: live bytes (kind=live) and slab bytes held for the class (kind=slab).",
        "gauge",
    ),
    (
        "shitspeak_allocator_size_class_objects",
        "Live objects per size class.",
        "gauge",
    ),
    (
        "shitspeak_memory_component_items",
        "Entries held by an in-memory structure, by component.",
        "gauge",
    ),
    (
        "shitspeak_memory_component_bytes",
        "Estimated bytes held by an in-memory structure (payload lengths, a lower bound where buffers are shared; declared sizes, an upper bound, for UDP fragments). Only components that can tell.",
        "gauge",
    ),
];

/// Cost of the scrape itself, exported so a slow collection is visible.
pub(crate) const MEMORY_SCRAPE_SECONDS: (&str, &str, &str) = (
    "shitspeak_memory_scrape_seconds",
    "Seconds spent collecting memory metrics.",
    "gauge",
);

const CACHE_TTL: Duration = Duration::from_secs(5);
/// jemalloc's index for "all arenas merged" in `stats.arenas.<i>.*`.
#[cfg(target_os = "linux")]
const JEMALLOC_ARENAS_ALL: u32 = 4096;
/// Bound on size-class series. jemalloc has 36 small bins; large extents are
/// emitted largest-first until this many series exist.
#[cfg(target_os = "linux")]
const MAX_LARGE_SIZE_CLASSES: usize = 40;

static JEMALLOC_DECLARED: AtomicBool = AtomicBool::new(false);
static CACHE: Mutex<Option<CachedSamples>> = Mutex::new(None);

struct CachedSamples {
    node_id: u16,
    taken: Instant,
    samples: Vec<PrometheusSample>,
}

/// Declare that jemalloc is the global allocator, so its statistics are
/// meaningful. Call once at startup from the binary that installs it. Builds
/// that use another allocator never call this and emit no allocator metrics.
pub fn declare_jemalloc_allocator() {
    JEMALLOC_DECLARED.store(true, Ordering::Relaxed);
}

/// All memory samples for this scrape. Collected at most once per
/// [`CACHE_TTL`], because the text and remote-write paths both ask.
pub(crate) fn memory_samples(node_id: u16) -> Vec<PrometheusSample> {
    let mut cache = CACHE.lock();
    if let Some(cached) = cache.as_ref()
        && cached.node_id == node_id
        && cached.taken.elapsed() < CACHE_TTL
    {
        return cached.samples.clone();
    }
    let started = Instant::now();
    let mut samples = collect_samples(node_id);
    samples.push(sample(
        MEMORY_SCRAPE_SECONDS.0,
        node_id,
        &[],
        started.elapsed().as_secs_f64(),
    ));
    *cache = Some(CachedSamples {
        node_id,
        taken: Instant::now(),
        samples: samples.clone(),
    });
    samples
}

fn collect_samples(node_id: u16) -> Vec<PrometheusSample> {
    let mut samples = Vec::new();
    #[cfg(target_os = "linux")]
    {
        linux_samples(node_id, &mut samples);
        if JEMALLOC_DECLARED.load(Ordering::Relaxed)
            && let Some(reading) = read_jemalloc()
        {
            allocator_samples(node_id, &reading, &mut samples);
        }
    }
    component_samples(node_id, &memory::collect(), &mut samples);
    samples
}

fn sample(name: &str, node_id: u16, labels: &[(&str, &str)], value: f64) -> PrometheusSample {
    let mut all = Vec::with_capacity(labels.len() + 1);
    all.push(("node".to_owned(), node_id.to_string()));
    all.extend(
        labels
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    PrometheusSample::new(name, all, value)
}

/// Same `(component, scope)` reported by several instances is summed.
fn component_samples(node_id: u16, reports: &[ComponentMemory], out: &mut Vec<PrometheusSample>) {
    use std::collections::BTreeMap;

    let mut totals: BTreeMap<(&'static str, Option<&str>), (u64, Option<u64>)> = BTreeMap::new();
    for report in reports {
        let entry = totals
            .entry((report.component(), report.scope()))
            .or_insert((0, None));
        entry.0 = entry.0.saturating_add(report.items());
        if let Some(bytes) = report.bytes() {
            entry.1 = Some(entry.1.unwrap_or(0).saturating_add(bytes));
        }
    }
    for ((component, scope), (items, bytes)) in totals {
        let mut labels = vec![("component", component)];
        if let Some(scope) = scope {
            labels.push(("scope", scope));
        }
        out.push(sample(
            "shitspeak_memory_component_items",
            node_id,
            &labels,
            items as f64,
        ));
        if let Some(bytes) = bytes {
            out.push(sample(
                "shitspeak_memory_component_bytes",
                node_id,
                &labels,
                bytes as f64,
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Parsers. Pure functions over file contents, so they are testable anywhere.
// ---------------------------------------------------------------------------

/// Value of a `Key:   123 kB` line, in bytes.
#[cfg(any(target_os = "linux", test))]
fn kb_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(key)?.strip_prefix(':')?;
        let kilobytes = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        Some(kilobytes.saturating_mul(1024))
    })
}

/// Value of a plain `Key   123` line (the `/proc/vmstat` layout).
#[cfg(any(target_os = "linux", test))]
fn counter_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == key).then(|| parts.next()?.parse::<u64>().ok())?
    })
}

/// Plain integer on a `Key: 123` line (`Threads:`).
#[cfg(any(target_os = "linux", test))]
fn plain_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)?
            .strip_prefix(':')?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    })
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq)]
struct PressureLine {
    scope: String,
    avg10: f64,
    avg60: f64,
    avg300: f64,
    total_micros: u64,
}

/// `/proc/pressure/memory`: `some avg10=0.00 avg60=0.00 avg300=0.00 total=0`.
#[cfg(any(target_os = "linux", test))]
fn parse_pressure(text: &str) -> Vec<PressureLine> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let scope = parts.next()?.to_owned();
            let mut line = PressureLine {
                scope,
                avg10: 0.0,
                avg60: 0.0,
                avg300: 0.0,
                total_micros: 0,
            };
            for field in parts {
                let (key, value) = field.split_once('=')?;
                match key {
                    "avg10" => line.avg10 = value.parse().ok()?,
                    "avg60" => line.avg60 = value.parse().ok()?,
                    "avg300" => line.avg300 = value.parse().ok()?,
                    "total" => line.total_micros = value.parse().ok()?,
                    _ => {}
                }
            }
            Some(line)
        })
        .collect()
}

/// The bracketed selection in `always [madvise] never`.
#[cfg(any(target_os = "linux", test))]
fn bracketed_choice(text: &str) -> Option<&str> {
    let start = text.find('[')? + 1;
    let end = text[start..].find(']')? + start;
    Some(&text[start..end])
}

/// Cgroup v2 path from `/proc/self/cgroup` (`0::/system.slice/x.service`).
#[cfg(any(target_os = "linux", test))]
fn cgroup_v2_path(text: &str) -> Option<&str> {
    text.lines().find_map(|line| line.strip_prefix("0::"))
}

/// A cgroup limit file holds a number, or `max` for "no limit".
#[cfg(any(target_os = "linux", test))]
fn cgroup_limit(text: &str) -> Option<u64> {
    let text = text.trim();
    if text == "max" {
        None
    } else {
        text.parse().ok()
    }
}

// ---------------------------------------------------------------------------
// Linux collection.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

#[cfg(target_os = "linux")]
fn linux_samples(node_id: u16, out: &mut Vec<PrometheusSample>) {
    process_samples(node_id, out);
    host_samples(node_id, out);
    cgroup_samples(node_id, out);
}

#[cfg(target_os = "linux")]
fn process_samples(node_id: u16, out: &mut Vec<PrometheusSample>) {
    const NAME: &str = "shitspeak_process_memory_bytes";
    if let Some(status) = read("/proc/self/status") {
        for (kind, key) in [
            ("rss_anon", "RssAnon"),
            ("rss_file", "RssFile"),
            ("rss_shmem", "RssShmem"),
            ("swap", "VmSwap"),
            ("hwm", "VmHWM"),
            ("vm_size", "VmSize"),
            ("vm_data", "VmData"),
        ] {
            if let Some(bytes) = kb_field(&status, key) {
                out.push(sample(NAME, node_id, &[("kind", kind)], bytes as f64));
            }
        }
        if let Some(threads) = plain_field(&status, "Threads") {
            out.push(sample(
                "shitspeak_process_threads",
                node_id,
                &[],
                threads as f64,
            ));
        }
    }
    if let Some(rollup) = read("/proc/self/smaps_rollup")
        && let Some(bytes) = kb_field(&rollup, "AnonHugePages")
    {
        out.push(sample(
            NAME,
            node_id,
            &[("kind", "anon_huge")],
            bytes as f64,
        ));
    }
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        // The directory handle being read is itself one of the entries.
        let open = entries.count().saturating_sub(1);
        out.push(sample(
            "shitspeak_process_open_fds",
            node_id,
            &[],
            open as f64,
        ));
    }
}

#[cfg(target_os = "linux")]
fn host_samples(node_id: u16, out: &mut Vec<PrometheusSample>) {
    if let Some(meminfo) = read("/proc/meminfo") {
        for (kind, key) in [
            ("total", "MemTotal"),
            ("available", "MemAvailable"),
            ("active_anon", "Active(anon)"),
            ("inactive_anon", "Inactive(anon)"),
            ("anon_pages", "AnonPages"),
            ("anon_huge", "AnonHugePages"),
            ("cached", "Cached"),
            ("swap_total", "SwapTotal"),
            ("swap_free", "SwapFree"),
        ] {
            if let Some(bytes) = kb_field(&meminfo, key) {
                out.push(sample(
                    "shitspeak_host_memory_bytes",
                    node_id,
                    &[("kind", kind)],
                    bytes as f64,
                ));
            }
        }
    }
    if let Some(vmstat) = read("/proc/vmstat") {
        for (event, key) in [
            ("oom_kill", "oom_kill"),
            ("thp_fault_alloc", "thp_fault_alloc"),
            ("thp_collapse_alloc", "thp_collapse_alloc"),
            ("thp_split_page", "thp_split_page"),
            ("pgmajfault", "pgmajfault"),
            ("swap_in", "pswpin"),
            ("swap_out", "pswpout"),
        ] {
            if let Some(count) = counter_field(&vmstat, key) {
                out.push(sample(
                    "shitspeak_host_memory_events_total",
                    node_id,
                    &[("event", event)],
                    count as f64,
                ));
            }
        }
    }
    if let Some(pressure) = read("/proc/pressure/memory") {
        for line in parse_pressure(&pressure) {
            for (window, ratio) in [("10", line.avg10), ("60", line.avg60), ("300", line.avg300)] {
                out.push(sample(
                    "shitspeak_host_memory_pressure_ratio",
                    node_id,
                    &[("scope", line.scope.as_str()), ("window", window)],
                    ratio / 100.0,
                ));
            }
            out.push(sample(
                "shitspeak_host_memory_pressure_stall_seconds_total",
                node_id,
                &[("scope", line.scope.as_str())],
                line.total_micros as f64 / 1_000_000.0,
            ));
        }
    }
    let thp = |name: &str| read(&format!("/sys/kernel/mm/transparent_hugepage/{name}"));
    if let (Some(enabled), Some(defrag)) = (thp("enabled"), thp("defrag")) {
        let max_ptes_none = thp("khugepaged/max_ptes_none").unwrap_or_default();
        out.push(sample(
            "shitspeak_host_thp_info",
            node_id,
            &[
                ("enabled", bracketed_choice(&enabled).unwrap_or("unknown")),
                ("defrag", bracketed_choice(&defrag).unwrap_or("unknown")),
                ("max_ptes_none", max_ptes_none.trim()),
            ],
            1.0,
        ));
    }
}

#[cfg(target_os = "linux")]
fn cgroup_samples(node_id: u16, out: &mut Vec<PrometheusSample>) {
    let Some(membership) = read("/proc/self/cgroup") else {
        return;
    };
    let Some(path) = cgroup_v2_path(&membership) else {
        return;
    };
    let directory = format!("/sys/fs/cgroup{}", path.trim_end());
    for (kind, file) in [
        ("current", "memory.current"),
        ("max", "memory.max"),
        ("high", "memory.high"),
        ("swap_current", "memory.swap.current"),
    ] {
        if let Some(text) = read(&format!("{directory}/{file}"))
            && let Some(bytes) = cgroup_limit(&text)
        {
            out.push(sample(
                "shitspeak_cgroup_memory_bytes",
                node_id,
                &[("kind", kind)],
                bytes as f64,
            ));
        }
    }
    if let Some(events) = read(&format!("{directory}/memory.events")) {
        for event in ["low", "high", "max", "oom", "oom_kill"] {
            if let Some(count) = counter_field(&events, event) {
                out.push(sample(
                    "shitspeak_cgroup_memory_events_total",
                    node_id,
                    &[("event", event)],
                    count as f64,
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// jemalloc.
// ---------------------------------------------------------------------------

/// One size class: `size` is the region size in bytes.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq)]
struct SizeClass {
    size: usize,
    live_objects: u64,
    slab_bytes: u64,
}

/// Everything read from jemalloc in one pass.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default, PartialEq)]
struct AllocatorReading {
    allocated: u64,
    active: u64,
    resident: u64,
    mapped: u64,
    retained: u64,
    metadata: u64,
    dirty: u64,
    muzzy: u64,
    small_allocated: u64,
    large_allocated: u64,
    dirty_purge_runs: u64,
    dirty_purged_pages: u64,
    muzzy_purge_runs: u64,
    muzzy_purged_pages: u64,
    narenas: u32,
    background_thread: bool,
    dirty_decay_ms: i64,
    muzzy_decay_ms: i64,
    small: Vec<SizeClass>,
    large: Vec<SizeClass>,
}

#[cfg(target_os = "linux")]
fn read_jemalloc() -> Option<AllocatorReading> {
    use tikv_jemalloc_ctl::{epoch, raw, stats};

    // Statistics are snapshots: refresh them. An error means jemalloc was built
    // without `stats`, in which case there is nothing to report.
    epoch::advance().ok()?;
    let usize_at = |name: &str| -> Option<u64> {
        let name = format!("{name}\0");
        // SAFETY: every name read as `usize` here is a `size_t` mallctl.
        unsafe { raw::read::<usize>(name.as_bytes()) }
            .ok()
            .map(|value| value as u64)
    };
    let u64_at = |name: &str| -> Option<u64> {
        let name = format!("{name}\0");
        // SAFETY: every name read as `u64` here is a `uint64_t` mallctl.
        unsafe { raw::read::<u64>(name.as_bytes()) }.ok()
    };
    let u32_at = |name: &str| -> Option<u32> {
        let name = format!("{name}\0");
        // SAFETY: every name read as `u32` here is an `unsigned` mallctl.
        unsafe { raw::read::<u32>(name.as_bytes()) }.ok()
    };

    let page = usize_at("arenas.page")?;
    let arena = |suffix: &str| format!("stats.arenas.{JEMALLOC_ARENAS_ALL}.{suffix}");
    let mut reading = AllocatorReading {
        allocated: stats::allocated::read().ok()? as u64,
        active: stats::active::read().ok()? as u64,
        resident: stats::resident::read().ok()? as u64,
        mapped: stats::mapped::read().ok()? as u64,
        retained: stats::retained::read().ok()? as u64,
        metadata: stats::metadata::read().ok()? as u64,
        dirty: usize_at(&arena("pdirty")).unwrap_or(0) * page,
        muzzy: usize_at(&arena("pmuzzy")).unwrap_or(0) * page,
        small_allocated: usize_at(&arena("small.allocated")).unwrap_or(0),
        large_allocated: usize_at(&arena("large.allocated")).unwrap_or(0),
        dirty_purge_runs: u64_at(&arena("dirty_npurge")).unwrap_or(0),
        dirty_purged_pages: u64_at(&arena("dirty_purged")).unwrap_or(0),
        muzzy_purge_runs: u64_at(&arena("muzzy_npurge")).unwrap_or(0),
        muzzy_purged_pages: u64_at(&arena("muzzy_purged")).unwrap_or(0),
        narenas: u32_at("arenas.narenas").unwrap_or(0),
        // SAFETY: `opt.background_thread` is a `bool`; the decay options are `ssize_t`.
        background_thread: unsafe { raw::read::<bool>(b"opt.background_thread\0") }
            .unwrap_or(false),
        dirty_decay_ms: unsafe { raw::read::<isize>(b"opt.dirty_decay_ms\0") }
            .map(|value| value as i64)
            .unwrap_or(-1),
        muzzy_decay_ms: unsafe { raw::read::<isize>(b"opt.muzzy_decay_ms\0") }
            .map(|value| value as i64)
            .unwrap_or(-1),
        ..AllocatorReading::default()
    };

    for bin in 0..u32_at("arenas.nbins").unwrap_or(0) {
        let live = usize_at(&arena(&format!("bins.{bin}.curregs"))).unwrap_or(0);
        let slabs = usize_at(&arena(&format!("bins.{bin}.curslabs"))).unwrap_or(0);
        if live == 0 && slabs == 0 {
            continue;
        }
        let size = usize_at(&format!("arenas.bin.{bin}.size")).unwrap_or(0);
        let slab_size = usize_at(&format!("arenas.bin.{bin}.slab_size")).unwrap_or(0);
        reading.small.push(SizeClass {
            size: size as usize,
            live_objects: live,
            slab_bytes: slabs.saturating_mul(slab_size),
        });
    }
    // Large extents: every class is a distinct size; report the biggest holders.
    let mut large = Vec::new();
    for extent in 0..u32_at("arenas.nlextents").unwrap_or(0) {
        let live = usize_at(&arena(&format!("lextents.{extent}.curlextents"))).unwrap_or(0);
        if live == 0 {
            continue;
        }
        let size = usize_at(&format!("arenas.lextent.{extent}.size")).unwrap_or(0);
        large.push(SizeClass {
            size: size as usize,
            live_objects: live,
            slab_bytes: 0,
        });
    }
    large.sort_by_key(|class| std::cmp::Reverse(class.size as u64 * class.live_objects));
    large.truncate(MAX_LARGE_SIZE_CLASSES);
    reading.large = large;
    Some(reading)
}

#[cfg(any(target_os = "linux", test))]
fn allocator_samples(node_id: u16, reading: &AllocatorReading, out: &mut Vec<PrometheusSample>) {
    let background_thread = reading.background_thread.to_string();
    let dirty_decay_ms = reading.dirty_decay_ms.to_string();
    let muzzy_decay_ms = reading.muzzy_decay_ms.to_string();
    let narenas = reading.narenas.to_string();
    out.push(sample(
        "shitspeak_allocator_info",
        node_id,
        &[
            ("allocator", "jemalloc"),
            ("background_thread", background_thread.as_str()),
            ("dirty_decay_ms", dirty_decay_ms.as_str()),
            ("muzzy_decay_ms", muzzy_decay_ms.as_str()),
            ("narenas", narenas.as_str()),
        ],
        1.0,
    ));
    for (kind, bytes) in [
        ("allocated", reading.allocated),
        ("active", reading.active),
        ("resident", reading.resident),
        ("mapped", reading.mapped),
        ("retained", reading.retained),
        ("metadata", reading.metadata),
        ("dirty", reading.dirty),
        ("muzzy", reading.muzzy),
        ("small_allocated", reading.small_allocated),
        ("large_allocated", reading.large_allocated),
    ] {
        out.push(sample(
            "shitspeak_allocator_memory_bytes",
            node_id,
            &[("kind", kind)],
            bytes as f64,
        ));
    }
    for (kind, count) in [
        ("dirty_purge_runs", reading.dirty_purge_runs),
        ("dirty_purged_pages", reading.dirty_purged_pages),
        ("muzzy_purge_runs", reading.muzzy_purge_runs),
        ("muzzy_purged_pages", reading.muzzy_purged_pages),
    ] {
        out.push(sample(
            "shitspeak_allocator_purge_total",
            node_id,
            &[("kind", kind)],
            count as f64,
        ));
    }
    for (class_kind, classes) in [("small", &reading.small), ("large", &reading.large)] {
        for class in classes {
            let size = class.size.to_string();
            let labels = [("class", class_kind), ("size", size.as_str())];
            let live_bytes = class.size as u64 * class.live_objects;
            out.push(sample(
                "shitspeak_allocator_size_class_bytes",
                node_id,
                &[labels[0], labels[1], ("kind", "live")],
                live_bytes as f64,
            ));
            if class.slab_bytes > 0 {
                out.push(sample(
                    "shitspeak_allocator_size_class_bytes",
                    node_id,
                    &[labels[0], labels[1], ("kind", "slab")],
                    class.slab_bytes as f64,
                ));
            }
            out.push(sample(
                "shitspeak_allocator_size_class_objects",
                node_id,
                &labels,
                class.live_objects as f64,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tshitspeak-rs\nVmSize:\t 2880444 kB\nVmHWM:\t 2250736 kB\nVmRSS:\t 1765864 kB\nRssAnon:\t 1730268 kB\nRssFile:\t   35596 kB\nRssShmem:\t       0 kB\nVmData:\t 2000000 kB\nVmSwap:\t       0 kB\nThreads:\t33\n";

    #[test]
    fn kb_fields_are_converted_to_bytes() {
        assert_eq!(kb_field(STATUS, "RssAnon"), Some(1_730_268 * 1024));
        assert_eq!(kb_field(STATUS, "VmSwap"), Some(0));
        assert_eq!(kb_field(STATUS, "Missing"), None);
    }

    #[test]
    fn a_key_must_match_exactly_not_by_prefix() {
        // `Rss` must not match `RssAnon`, and `VmData` must not match `VmDataX`.
        assert_eq!(kb_field("RssAnon: 5 kB\n", "Rss"), None);
        assert_eq!(
            kb_field("Active(anon):   7 kB\n", "Active(anon)"),
            Some(7 * 1024)
        );
        assert_eq!(kb_field("Active(file):   9 kB\n", "Active(anon)"), None);
    }

    #[test]
    fn plain_and_counter_fields_parse() {
        assert_eq!(plain_field(STATUS, "Threads"), Some(33));
        let vmstat = "nr_free_pages 123\noom_kill 4\nthp_collapse_alloc 281450\n";
        assert_eq!(counter_field(vmstat, "oom_kill"), Some(4));
        assert_eq!(counter_field(vmstat, "thp_collapse_alloc"), Some(281_450));
        assert_eq!(counter_field(vmstat, "thp_collapse"), None);
    }

    #[test]
    fn pressure_lines_parse_both_scopes() {
        let text = "some avg10=1.50 avg60=0.25 avg300=0.00 total=5000000\nfull avg10=0.10 avg60=0.00 avg300=0.00 total=250000\n";
        let lines = parse_pressure(text);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].scope, "some");
        assert_eq!(lines[0].avg10, 1.5);
        assert_eq!(lines[0].total_micros, 5_000_000);
        assert_eq!(lines[1].scope, "full");
        assert_eq!(lines[1].total_micros, 250_000);
    }

    #[test]
    fn thp_selection_is_the_bracketed_word() {
        assert_eq!(bracketed_choice("[always] madvise never"), Some("always"));
        assert_eq!(
            bracketed_choice("always defer [madvise] never"),
            Some("madvise")
        );
        assert_eq!(bracketed_choice("none"), None);
    }

    #[test]
    fn cgroup_helpers_handle_max_and_the_v2_line() {
        assert_eq!(
            cgroup_v2_path("0::/system.slice/shitspeak-rs.service\n"),
            Some("/system.slice/shitspeak-rs.service")
        );
        assert_eq!(cgroup_v2_path("12:memory:/legacy\n"), None);
        assert_eq!(cgroup_limit("max\n"), None);
        assert_eq!(cgroup_limit("1073741824\n"), Some(1_073_741_824));
    }

    #[test]
    fn component_reports_are_summed_per_component_and_scope() {
        let reports = vec![
            ComponentMemory::new("m_test_a", 2).with_bytes(20),
            ComponentMemory::new("m_test_a", 3).with_bytes(30),
            ComponentMemory::new("m_test_a", 1).with_scope("x"),
            ComponentMemory::new("m_test_b", 4),
        ];
        let mut out = Vec::new();
        component_samples(7, &reports, &mut out);

        let find = |name: &str, component: &str, scope: Option<&str>| {
            out.iter().find(|sample| {
                sample.name() == name
                    && sample
                        .labels()
                        .iter()
                        .any(|(k, v)| k == "component" && v == component)
                    && sample
                        .labels()
                        .iter()
                        .find(|(k, _)| k == "scope")
                        .map(|(_, v)| v.as_str())
                        == scope
            })
        };
        assert_eq!(
            find("shitspeak_memory_component_items", "m_test_a", None)
                .unwrap()
                .value(),
            5.0
        );
        assert_eq!(
            find("shitspeak_memory_component_bytes", "m_test_a", None)
                .unwrap()
                .value(),
            50.0
        );
        assert_eq!(
            find("shitspeak_memory_component_items", "m_test_a", Some("x"))
                .unwrap()
                .value(),
            1.0
        );
        // A component that never reports bytes emits no bytes series.
        assert!(find("shitspeak_memory_component_bytes", "m_test_b", None).is_none());
        assert_eq!(
            find("shitspeak_memory_component_items", "m_test_b", None)
                .unwrap()
                .value(),
            4.0
        );
    }

    #[test]
    fn allocator_samples_expose_live_versus_resident_and_size_classes() {
        let reading = AllocatorReading {
            allocated: 100,
            active: 150,
            resident: 400,
            dirty: 200,
            narenas: 8,
            dirty_decay_ms: 10_000,
            small: vec![SizeClass {
                size: 64,
                live_objects: 10,
                slab_bytes: 8192,
            }],
            large: vec![SizeClass {
                size: 1 << 20,
                live_objects: 2,
                slab_bytes: 0,
            }],
            ..AllocatorReading::default()
        };
        let mut out = Vec::new();
        allocator_samples(3, &reading, &mut out);

        let kind = |wanted: &str| {
            out.iter()
                .find(|sample| {
                    sample.name() == "shitspeak_allocator_memory_bytes"
                        && sample
                            .labels()
                            .iter()
                            .any(|(k, v)| k == "kind" && v == wanted)
                })
                .map(PrometheusSample::value)
        };
        assert_eq!(kind("allocated"), Some(100.0));
        assert_eq!(kind("resident"), Some(400.0));
        assert_eq!(kind("dirty"), Some(200.0));

        let class_bytes = |size: &str, which: &str| {
            out.iter()
                .find(|sample| {
                    sample.name() == "shitspeak_allocator_size_class_bytes"
                        && sample
                            .labels()
                            .iter()
                            .any(|(k, v)| k == "size" && v == size)
                        && sample
                            .labels()
                            .iter()
                            .any(|(k, v)| k == "kind" && v == which)
                })
                .map(PrometheusSample::value)
        };
        assert_eq!(class_bytes("64", "live"), Some(640.0));
        assert_eq!(class_bytes("64", "slab"), Some(8192.0));
        assert_eq!(class_bytes("1048576", "live"), Some(2_097_152.0));
        assert_eq!(class_bytes("1048576", "slab"), None);
        let info = out
            .iter()
            .find(|s| s.name() == "shitspeak_allocator_info")
            .unwrap();
        assert!(
            info.labels()
                .contains(&("narenas".to_owned(), "8".to_owned()))
        );
        assert!(
            info.labels()
                .contains(&("dirty_decay_ms".to_owned(), "10000".to_owned()))
        );
    }

    #[test]
    fn every_emitted_family_has_a_header() {
        let reading = AllocatorReading::default();
        let mut out = Vec::new();
        allocator_samples(1, &reading, &mut out);
        component_samples(
            1,
            &[ComponentMemory::new("m_test_c", 1).with_bytes(1)],
            &mut out,
        );
        for sample in &out {
            assert!(
                MEMORY_METRIC_HEADERS
                    .iter()
                    .any(|(name, _, _)| *name == sample.name()),
                "no header for {}",
                sample.name()
            );
        }
    }
}
