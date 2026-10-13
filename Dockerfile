# syntax=docker/dockerfile:1.7
#
# Builds and runs the benchmarks for adaptor-faest (Rust, ./run-benchmarks.sh)
# and the Ciampi et al. baseline (C++, baseline/tools/bench_adaptor.py).
#
#   docker build -t adaptor-faest-bench .
#   docker run --rm -v "$PWD/results:/results" adaptor-faest-bench
#
# See the "Docker" section of README.md for details.

# Rust 1.94.0 on Debian 13 "trixie" (which provides GCC 14, needed for the
# C++23 FAEST code in the baseline), pinned by digest. The baseline relies on
# AVX2, so the image is x86-64 only.
FROM --platform=linux/amd64 rust:1.94.0-trixie@sha256:f17e723020f87c1b4ac4ff6d73c9dfbb7d5cb978754c76641e47337d65f61e12

# Install the remaining tools from a fixed Debian snapshot so that the
# package versions do not drift over time.
ARG DEBIAN_SNAPSHOT=20260323T000000Z
RUN sed -i \
        -e "s|^URIs: http://deb.debian.org/debian-security|URIs: http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
        -e "s|^URIs: http://deb.debian.org/debian|URIs: http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends cmake jq python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY . .

# Same flags as run-benchmarks.sh, so that the script reuses these artifacts
# instead of recompiling.
ENV RUSTFLAGS="-C target-cpu=native" \
    CARGO_TERM_COLOR=never

# Build the adaptor-faest size report and benchmarks against Cargo.lock.
RUN cargo build --release --locked --bin report-signature-size \
    && cargo bench --locked --no-run

# baseline/faest-arch-opt is a git submodule. Source archives (and clones
# without `git submodule update --init`) leave it empty, in which case fetch
# the commit pinned by the submodule.
ARG FAEST_ARCH_OPT_REV=09b2ffbcd7a5fc3fbf931c9480d443056f79dfdd
RUN if [ ! -f baseline/faest-arch-opt/faest.cpp ]; then \
        rm -rf baseline/faest-arch-opt \
        && git clone https://github.com/faest-sign/faest-arch-opt.git baseline/faest-arch-opt \
        && git -C baseline/faest-arch-opt checkout --detach "${FAEST_ARCH_OPT_REV}"; \
    fi

# Build the baseline. The build directory must be baseline/build because
# CMakeLists.txt refers to ../kyber-avx2 relative to it. Kyber is built first
# since bench_adaptor does not declare a dependency on it.
RUN cmake -S baseline -B baseline/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build baseline/build --target kyber_build \
    && cmake --build baseline/build --target bench_adaptor -j"$(nproc)"

# Everything is built at this point; the benchmarks must not touch the network.
ENV CARGO_NET_OFFLINE=true

ENV RESULTS_DIR=/results
COPY --chmod=755 run-all-benchmarks.sh ./run-all-benchmarks.sh

CMD ["./run-all-benchmarks.sh"]
