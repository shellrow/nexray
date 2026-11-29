# Performance benchmarks

```bash
cargo bench --locked --manifest-path benchmarks/Cargo.toml
```

Criterion covers summary/malformed/DNS/detail decoding, filters, flow aggregation,
capture import, and table projection. Reports are in `benchmarks/target/criterion`.
Its record-size estimate is a layout check, not a resident-memory measurement.

For process resident-memory checks, run each scenario in a fresh process:

```bash
cargo run --locked --manifest-path benchmarks/Cargo.toml --bin memory -- small
cargo run --locked --manifest-path benchmarks/Cargo.toml --bin memory -- large
cargo run --locked --manifest-path benchmarks/Cargo.toml --bin memory -- empty
cargo run --locked --manifest-path benchmarks/Cargo.toml --bin memory -- churn
cargo run --locked --manifest-path benchmarks/Cargo.toml --bin memory -- analysis
```

Each scenario retains 100,000 records; nonempty payloads have independent
allocations. Churn appends 1.2 million packets under that retention limit;
analysis also stresses bounded conversation,
endpoint, and timeline aggregation with synthetic high-cardinality addresses.
Samples use `memory-stats` physical process memory after each batch. The maximum
sampled delta must fit `(payload_bytes + 1536) * 100000 + 16 MiB`; growth above the
second batch must remain at most 32 MiB. These budgets allow allocator
differences while detecting large regressions.

`cargo run --locked -p xtask -- check` includes all five scenarios, standalone
benchmark/fuzz compilation, and workspace checks. The benchmarks use the local
Nexray crates. These checks exclude native GUI allocations, transient within-batch peaks, and capture backend buffers.
