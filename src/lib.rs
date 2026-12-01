pub use shitspeak_runtime::*;

// Linux uses jemalloc; other platforms keep Rust's default allocator.
#[cfg(all(target_os = "linux", not(feature = "memory-profile")))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(target_os = "linux", feature = "memory-profile"))]
#[global_allocator]
static ALLOCATOR: shitspeak_memory_profile::ProfiledAllocator<shitspeak_memory_profile::MiMalloc> =
    shitspeak_memory_profile::ProfiledAllocator::new(shitspeak_memory_profile::MiMalloc);

/// Tell the memory metrics which allocator this binary installed, so they only
/// publish allocator statistics that mean something. Call once at startup.
pub fn declare_allocator_metrics() {
    #[cfg(all(target_os = "linux", not(feature = "memory-profile")))]
    shitspeak_runtime::memory_metrics::declare_jemalloc_allocator();
}

#[cfg(all(target_os = "linux", feature = "memory-profile"))]
pub fn start_memory_profile() -> std::io::Result<Option<shitspeak_memory_profile::Observation>> {
    shitspeak_memory_profile::start_from_env(&ALLOCATOR)
}

pub mod cli {
    use std::path::PathBuf;

    use clap::Parser;

    #[derive(Debug, Parser)]
    #[command(author, version, about)]
    pub struct Args {
        /// Path to the TOML configuration file.
        #[arg(short = 'c', long, value_name = "PATH", default_value = "config.toml")]
        pub config: PathBuf,
    }
}
