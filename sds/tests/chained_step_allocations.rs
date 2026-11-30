//! A chain runs on every regex match, so after warm-up it must not allocate: scratch and regex
//! caches are per-thread and reused. This is its own test binary because it replaces the global
//! allocator. Allocations are counted per thread, so tests running in parallel don't interfere.

#[path = "../benches/support/chained_step.rs"]
mod chained_step;

use chained_step::{
    atlassian, chain_validator, chain_validator_with_default, every_op_chain, every_op_tokens,
    github, json_payload_chain, json_payload_tokens,
};
use dd_sds::{DefaultResponse, Validator, validate_chain_strict};
use serde_json::Value as JsonValue;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::{Arc, Barrier};

struct CountingAllocator;

thread_local! {
    // `const` and drop-free, so the allocator can touch it without allocating or registering a
    // destructor.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn count_allocation() {
    // Fails only during thread teardown, when nothing is being measured.
    let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count_allocation();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn allocations_on_this_thread() -> usize {
    ALLOCATIONS.with(Cell::get)
}

const MEASURED_ROUNDS: usize = 20;

struct Case {
    name: &'static str,
    validator: Arc<dyn Validator>,
    valid_tokens: Vec<String>,
    invalid_tokens: Vec<String>,
}

/// Each chain is checked to really run, not fall back to a constant, before its allocations
/// count: valid tokens pass under `default_response: fail` and invalid ones fail under `pass`.
fn case(
    name: &'static str,
    chain_config: JsonValue,
    valid_tokens: Vec<String>,
    invalid_tokens: Vec<String>,
) -> Case {
    assert_eq!(validate_chain_strict(&chain_config), Ok(()), "{name}");
    let validator = chain_validator(&chain_config);
    let lenient = chain_validator_with_default(&chain_config, DefaultResponse::Pass);
    for token in &valid_tokens {
        assert!(validator.is_valid_match(token), "{name}: {token}");
    }
    for token in &invalid_tokens {
        assert!(!lenient.is_valid_match(token), "{name}: {token}");
    }
    Case {
        name,
        validator,
        valid_tokens,
        invalid_tokens,
    }
}

fn cases() -> Vec<Case> {
    let atlassian = atlassian();
    let github = github();
    let (every_op_valid, every_op_invalid) = every_op_tokens();
    let (json_valid, json_invalid) = json_payload_tokens();
    vec![
        case(
            "atlassian",
            atlassian.chain_config,
            atlassian.valid_tokens,
            atlassian.invalid_tokens,
        ),
        case(
            "github",
            github.chain_config,
            github.valid_tokens,
            github.invalid_tokens,
        ),
        case(
            "every_op",
            every_op_chain(),
            every_op_valid,
            every_op_invalid,
        ),
        case(
            "json_payload",
            json_payload_chain(),
            json_valid,
            json_invalid,
        ),
    ]
}

fn validate_every_token(case: &Case) {
    for token in case.valid_tokens.iter().chain(&case.invalid_tokens) {
        std::hint::black_box(case.validator.is_valid_match(std::hint::black_box(token)));
    }
}

/// Warms up on this thread, then waits on `start` so the measured rounds of every thread overlap.
fn allocations_after_warm_up(case: &Case, start: &Barrier) -> usize {
    validate_every_token(case);
    start.wait();
    let before = allocations_on_this_thread();
    for _ in 0..MEASURED_ROUNDS {
        validate_every_token(case);
    }
    allocations_on_this_thread() - before
}

fn assert_no_allocation_after_warm_up(threads: usize) {
    for case in cases() {
        let start = Barrier::new(threads);
        let allocations: Vec<usize> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| scope.spawn(|| allocations_after_warm_up(&case, &start)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("thread completes"))
                .collect()
        });
        assert_eq!(
            allocations,
            vec![0; threads],
            "{}: allocations per thread after warm-up",
            case.name
        );
    }
}

#[test]
fn chains_do_not_allocate_after_warm_up_on_one_thread() {
    assert_no_allocation_after_warm_up(1);
}

#[test]
fn chains_do_not_allocate_after_warm_up_on_eight_threads() {
    assert_no_allocation_after_warm_up(8);
}
