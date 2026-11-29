# Fuzzing

Install `cargo-fuzz` and a nightly Rust toolchain. From this directory, run a
parser target:

```sh
cargo +nightly fuzz run packet
cargo +nightly fuzz run capture_file
cargo +nightly fuzz run filter
```

The packet target exercises decoding, checksums, and filter evaluation with
inputs up to 1 MiB. The capture-file target reads and exports pcapng metadata,
with up to 4 MiB of input and 4,096 packets per iteration. Filter input is capped
at 64 KiB. These input limits are separate from the parser's record limits.

For a bounded run, pass libFuzzer limits after `--`:

```sh
cargo +nightly fuzz run capture_file -- -max_total_time=20 -rss_limit_mb=2048 -max_len=65536
```

Minimize a failing input with `cargo +nightly fuzz tmin <target> <input>`, then
add a synthetic reproducer and regression test. Do not commit captures
containing credentials or personal network data. Generated crash artifacts and
coverage reports are ignored by Git.
