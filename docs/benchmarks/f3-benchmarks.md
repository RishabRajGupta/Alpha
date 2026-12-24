# Alpha Phase F3 Benchmarks (`F3-7`)

Measured on macOS aarch64 using `cargo bench -p alpha-store --bench f1_8_baseline -- --quick` (Criterion, 10 samples).

## F1 vs F3 Core Pipeline Comparison

| Benchmark | F1 Baseline Median | F3 Median (Spread) | Delta vs F1 |
| --- | --- | --- | --- |
| `f1_8_status_10k/scan_10k_files` | `33.808 ms` | `27.801 ms` (`27.740–27.816 ms`) | **-17.8%** (faster) |
| `f1_8_snapshot_throughput/seal_1mb_snapshot_tree` | `3.4895 ms` (`286.57 MiB/s`) | `3.3627 ms` (`297.38 MiB/s`, `3.3624–3.3628 ms`) | **-3.6%** (faster) |
| `seal_open_scaled/10MB` | `4.66 ms` | `4.5964 ms` (`4.5928–4.5974 ms`) | **-1.4%** |
| `seal_open_scaled/100MB` | `4.70 ms` | `4.5932 ms` (`4.5815–4.6397 ms`) | **-2.3%** |
| `seal_open_scaled/1GB` | `4.73 ms` | `4.6042 ms` (`4.5753–4.6115 ms`) | **-2.7%** |

## F3 Replication & Transfer Scheduler Scaling (5 / 25 / 100 Peers, R=3 / R=5)

| Benchmark | 5 Peers Median (Spread) | 25 Peers Median (Spread) | 100 Peers Median (Spread) |
| --- | --- | --- | --- |
| `rendezvous_r3` | `531.78 ns` (`531.43–531.86 ns`) | `2.3383 µs` (`2.3122–2.4424 µs`) | `8.5810 µs` (`8.5444–8.5902 µs`) |
| `rendezvous_r5` | `615.58 ns` (`615.25–616.89 ns`) | `2.2719 µs` (`2.2704–2.2722 µs`) | `8.6776 µs` (`8.6721–8.6994 µs`) |
| `scheduler_dispatch` (16 chunks) | `5.2438 µs` (`5.1982–5.2553 µs`) | `22.896 µs` (`22.822–23.192 µs`) | `109.51 µs` (`108.36–114.12 µs`) |
