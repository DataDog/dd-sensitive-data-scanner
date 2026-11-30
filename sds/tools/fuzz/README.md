# SDS Fuzz Tester

This uses AFL (American Fuzzy Lop) to generate input that will try to make the test program fail (panic / crash /
freeze / etc.).

The test program (`main.rs`) will take the input, convert it into a regex pattern / input and then run some, run the
scanner, then run sanity checks / asserts on the result.

By default, the `hyperscan` feature of the fuzz tester is enabled, which allowing comparing the results against
Hyperscan. To run the fuzz tester without this (on architectures that don't support Hyperscan) disable the feature
with `--no-default-features`

## How to run

- Install AFL (`cargo install cargo-afl`).
- You may need to run `cargo-afl afl system-config` (You will get an error when running if this is needed)
- Add any additional starting inputs as desired to `inputs.txt`. These should all be VALID inputs. This helps AFL find "
  interesting" inputs faster. Each line is treated as a separate input. Do not modify files in the `in/` directory,
  those are generated automatically.
- Run the fuzzer with `./run_fuzz.sh`. This will run forever. Just let it run for as long as you are willing (it could
  take hours or days to find a crash).
- For an explanation of what the status screen means, you can read more about it
  here: https://lcamtuf.coredump.cx/afl/status_screen.txt
- the `out` directory will be populated with any issues found. The `crashes` or `hangs` directory inside here will
  contain files of the input used to cause the failure.
- If any crashes are unique / currently unknown, open a Jira issue for the issue.

## Troubleshooting / Known issues

- If you get an error about "on-demand CPU frequency scaling" and don't want to follow the instructions to fix it, you
  can just set the `AFL_SKIP_CPUFREQ` environment variable to `true` to skip this step. Fuzzing will be a bit slower.
- The scripts provided only run AFL on a single core. This can be improved in the future to utilize more cores.

## ChainedStepValidator target

`src/chained_step.rs` (binary `fuzz_chained_step`) fuzzes chained-step validator configs and the tokens they
validate. The fuzz bytes are read as a stream of decisions (see `src/chained_step_fuzz.rs`), so most inputs
produce chains that compile and run. It checks that nothing panics, that a rule with a valid `default_response`
always loads, that strictly valid chains load, that evaluation is deterministic across calls and cache clears,
and that the GitHub and Atlassian parity chains agree with the hand-written validators.

- AFL: `cargo afl build --release --features sds-fuzz --bin fuzz_chained_step`, then
  `cargo afl fuzz -i <seed dir> -o out ../../target/release/fuzz_chained_step`. Any file works as a seed.
- Without AFL: `tests/chained_step_fuzz.rs` replays the same target on seeded inputs. It runs in `make test-rust`;
  set `CHAINED_STEP_FUZZ_RUNS` (default 3000) for a longer run, e.g.
  `CHAINED_STEP_FUZZ_RUNS=1000000 cargo test --release --test chained_step_fuzz`.
