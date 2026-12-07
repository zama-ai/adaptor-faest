# adaptor-faest

This repo is the artifact for the paper
"[Practical Adaptor Signatures for NP from Online/Offline NIZK](https://eprint.iacr.org/2026/2155.pdf)".
It implements the paper's post-quantum adaptor signature scheme on top of FAEST-128f. 
For comparison, it also contains a baseline implementation of an implementation of the [Ciampi et al.](https://eprint.iacr.org/2024/1773.pdf) adaptor signature construction, instantiated with FAEST-128f and the [Takahash-Zaverucha](https://eprint.iacr.org/2021/1704.pdf) verifiable encryption scheme. 

The root directory contains the main implementation and the benchmark code, see below for instructions and more details can be found in the paper. 
The `baseline` directory contains the C/C++ implementation of the baseline, see [baseline/README.md](./baseline/README.md) for instructions.

## Paper/artifact mapping

| Paper | Artifact |
|-------|----------|
| Online/Offline NIZK from VOLEitH | `src/onizk.rs` |
| Basic adaptor signature scheme | `src/standard.rs` |
| Adaptor signature with instance hiding | `src/instance_hiding.rs`, SHAKE-256 and RainHash constraints in `faest-rs/` |
| Evaluation: key/signature sizes and running times, compared with Ciampi et al. | `run-all-benchmarks.sh` -> `results/summary.csv` |
| Ciampi et al. baseline in the comparison table | `baseline/` |

## Modified third-party code

- **`faest-rs/`**: Based on [ait-crypto/faest-rs](https://github.com/ait-crypto/faest-rs) (FAEST v2)
  at the commit `bf7c9e23072a388b2aad3b5cf2f37f3677267af8`. To keep
  the repo small, the NIST KAT and JSON test vectors are left out. The changes
  relative to upstream are:
  - Exposed many internals that are usually behind the `faest_internal` module.
  - Added new VOLEitH constraints for SHAKE-256, RainHash and the instance-hiding OWF.

- **`baseline/`**: based on
  [faest-arch-opt](https://github.com/faest-sign/faest-arch-opt) (a git
  submodule, used unmodified) and the `helium_aes` code from
  [verenc-mpcith](https://github.com/akiratk0355/verenc-mpcith/tree/main/helium_aes).
  This repo adds the adaptor construction (`adaptor_signature.{h,cpp}`) and the
  benchmark tools (`tools/bench_adaptor.{cpp,py}`). See
  [baseline/README.md](./baseline/README.md).

## Dependencies

- **adaptor-faest**: Rust `1.94.0` (edition 2024). Crate versions are pinned
  in `Cargo.lock`. `run-benchmarks.sh` also needs `jq`.
- **baseline**: an x86-64 CPU with AVX2, CMake ≥ 3.12, GCC ≥ 13 (C++23) and
  Python 3. GMP and NTL are needed only for the optional unit tests.
- **Docker (recommended)**: everything above is pinned in the `Dockerfile`. It
  uses the `rust:1.94.0-trixie` image pinned by digest (rustc 1.94.0, GCC 14,
  Debian 13), and other packages come from a fixed Debian snapshot.

## Build and run

With Docker, on an x86-64 host:

```
docker build -t adaptor-faest-bench .
docker run --rm -v "$PWD/results:/results" adaptor-faest-bench
```

Natively:

```
cargo test --lib                      # correctness tests
./run-benchmarks.sh [out.csv]         # adaptor-faest only (default: bench-results.csv)
./run-all-benchmarks.sh               # adaptor-faest + baseline; baseline must be built first,
                                      # see baseline/README.md or the Dockerfile
```

Set `RUSTFLAGS="-C target-cpu=native"` for best performance. The scripts set
it automatically.

### Configuration

- **Scheme variant**: `run-benchmarks.sh` benchmarks two variants. `standard`
  is the basic scheme, and `instance-hiding` is the extension. To run a single
  one, use `cargo bench -- standard_adaptor_faest128f` or
  `cargo bench -- instance_hiding_adaptor_faest128f`.
- **Parameters**: the benchmarks use FAEST-128f (`benches/adaptor.rs`). The
  library is generic over every FAEST parameter set (`FAEST{128,192,256}{f,s}`
  and `FAESTEM*`).
- **Instance-hiding hash**: the ONIZK uses RainHash by default
  (`DefaultOnizkParameters` in `src/instance_hiding.rs`). To use SHAKE-256
  instead, set it to `FAESTInstanceHiding128fParameters`.
- **Baseline**: the Helium parameter set (`N`, `tau`) is selected by an
  argument to `bench_adaptor`. See [baseline/README.md](./baseline/README.md).

### Output

`run-all-benchmarks.sh` writes the following files to `results/`, or to
`$RESULTS_DIR` if set:

| File | Content |
|------|---------|
| `summary.csv` | One row per scheme, in the column order of the paper's comparison table: sizes of `apk`, `ask`, pre-signature and adapted signature in bytes, then KeyGen, preSign, pVer, Adapt, Ver and Ext in ms (medians for adaptor-faest, means over 100 runs for the baseline). |
| `adaptor-faest.csv`, `adaptor-faest.log` | Output of `./run-benchmarks.sh`: one row per (variant, step) with the median time in ms and the size in bytes (the `secret_key` row has a size but no time) |
| `criterion/` | Full criterion reports (open `criterion/report/index.html`) |
| `baseline-table.tex` | LaTeX table row printed by `baseline/tools/bench_adaptor.py` |
| `baseline-bench_adaptor_output.txt` | Raw per-iteration baseline timings |

Absolute timings depend on the machine. Sizes are deterministic and should
match the paper exactly. To print the sizes alone, run
`cargo run --release --bin report-signature-size`.

## Profiling

Install [flamegraph](https://github.com/flamegraph-rs/flamegraph), then run:

```
cargo flamegraph --freq 200 --bench adaptor -- --bench <benchmark_name> --profile-time 30
```

Here `<benchmark_name>` is a benchmark name such as `standard_adaptor_faest128f/adapt`.

## Disclaimer

This implementation is purely for academic purposes and not meant for production.

## License

This software is distributed under the BSD-3-Clause-Clear license. This
license applies to the entire repo except for subfolders that have their own
license file. In such cases, the license file in the subfolder takes precedence.
