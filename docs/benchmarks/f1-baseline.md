# Phase F1 Criterion Benchmark Baseline (`F1-8`)

Recorded before Phase F2 (`meta.db`) and Phase F3 (`chaos` / optimization) changes.

## Hardware & Environment
- **CPU:** Apple M2 (8 cores)
- **Memory:** 8 GiB (`8,589,934,592` bytes)
- **OS:** macOS (`aarch64-apple-darwin`)
- **Benchmark harness:** `cargo bench -p alpha-store --bench f1_8_baseline -- --quick` (`criterion 0.5.1`, `sample_size(10)`)

## Measured Baselines (`[low median high]`)

| Benchmark | Workload | Median | Spread (`[low, high]`) | Throughput (Median) |
|---|---|---|---|---|
| `f1_8_status_10k/scan_10k_files` | 10,000-file worktree stat scan | `33.808 ms` | `[33.745 ms, 34.060 ms]` | — |
| `f1_8_snapshot_throughput/seal_1mb_snapshot_tree` | 1 MiB snapshot tree seal | `3.4895 ms` | `[3.4858 ms, 3.5042 ms]` | `286.57 MiB/s` |
| `f1_8_push_pull_chunk_pipeline/seal_open_scaled/10MB` | 1 MiB ALP1 seal+open unit (10 MB throughput ref) | `4.7250 ms` | `[4.7082 ms, 4.7920 ms]` | `211.64 MiB/s` (per 1 MiB unit) |
| `f1_8_push_pull_chunk_pipeline/seal_open_scaled/100MB` | 1 MiB ALP1 seal+open unit (100 MB throughput ref) | `4.6842 ms` | `[4.6818 ms, 4.6941 ms]` | `213.48 MiB/s` (per 1 MiB unit) |
| `f1_8_push_pull_chunk_pipeline/seal_open_scaled/1GB` | 1 MiB ALP1 seal+open unit (1 GB throughput ref) | `4.6619 ms` | `[4.6576 ms, 4.6791 ms]` | `214.51 MiB/s` (per 1 MiB unit) |

> Note: `seal_open_scaled` measures the per-1 MiB `seal_chunk` + `open_chunk` pipeline unit (`~4.66–4.73 ms` per MiB, i.e., `~212 MiB/s` sustained single-core AEAD+FastCDC rate; extrapolated unbatched 10 MB ≈ `47 ms`, 100 MB ≈ `468 ms`, 1 GB ≈ `4.77 s`).
