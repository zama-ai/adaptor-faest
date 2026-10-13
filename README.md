# adaptor-faest

This repo contains the implementation of a post-quantum adaptor signature scheme,
based on the paper "[Practical Adaptor Signatures for NP from Online/Offline NIZK](https://eprint.iacr.org/2026/2155.pdf)".

The root directory contains the main implementation and the benchmark code, see below for instructions and more details can be found in the paper.
The `baseline` directory contains the C/C++ implementation of the baseline, see [baseline/README.md](./baseline/README.md) for instructions.

## Prerequisite

A rust compiler, at the time of writing the projected is tested with `rustc
1.94.0`. For the best performance, use

```
RUSTFLAGS="-C target-cpu=native"
```

when building the project.


## Benchmark

The basic benchmark can be executed by running the following script.  If no
input arguments are given, the result will be written to the file
`bench-results.csv`.


```
./run-benchmarks.sh
```

## Docker

The `Dockerfile` builds and runs both the benchmarks in this directory and the
baseline in `baseline/`, with a fixed toolchain: the `rust:1.94.0-trixie` image
(rustc 1.94.0, GCC 14, Debian 13) pinned by digest, other packages from a fixed
Debian snapshot, and Rust dependencies from `Cargo.lock`. The baseline needs
AVX2, so use an x86-64 host.

```
docker build -t adaptor-faest-bench .
docker run --rm -v "$PWD/results:/results" adaptor-faest-bench
```

If the `baseline/faest-arch-opt` submodule is not checked out, the build
fetches the pinned commit itself.

The results are written to `results/`:

| File | Content |
|------|---------|
| `summary.csv` | One row per scheme, in the same columns as the comparison table in the paper |
| `adaptor-faest.csv`, `adaptor-faest.log` | Output of `./run-benchmarks.sh` (timings in ms, sizes in bytes) |
| `criterion/` | Full criterion reports |
| `baseline-table.tex` | LaTeX row printed by `baseline/tools/bench_adaptor.py` |
| `baseline-bench_adaptor_output.txt` | Raw per-iteration baseline timings |

## Profiling


Follow the instructions on https://github.com/flamegraph-rs/flamegraph to
install the dependencies. Then run the following command.


```
cargo flamegraph --freq 200 --bench adaptor -- --bench <benchmark_name> --profile-time 30
```

Where `<benchmark_name>` is one of the benchmarks, e.g., `standard_adaptor_faest128f/adapt`.

## Disclaimer

This implementation is purely for academic purposes and not meant for production.

## License

This software is distributed under the BSD-3-Clause-Clear license.  This
license applies to the entire repo except for subfolders that have their own
license file. In such cases, the license file in the subfolder takes precedence.
