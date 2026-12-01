//! Shim: the counting global allocator lives in `shitspeak-test-support`.
//! A second `#[global_allocator]` in this crate conflicts with it at link time.

pub(crate) use shitspeak_test_support::count_allocations;
