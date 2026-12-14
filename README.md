# csnet

[![Development Workflow](../../actions/workflows/development.yml/badge.svg)](../../actions/workflows/development.yml)
[![csnet overhead](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/scionproto-contrib/csnet/badges/benchmark.json)](../../blob/badges/results.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/scionproto-contrib/csnet/blob/main/LICENSE)
[![Version](https://img.shields.io/github/release/scionproto-contrib/csnet.svg?label=version)](https://github.com/scionproto-contrib/csnet/releases/latest)

csnet is a C application programming library for communicating over a SCION network. More information about SCION can be
found [here](https://docs.scion.org/en/latest/overview.html). csnet exposes
a [BSD-socket-like](https://en.wikipedia.org/wiki/Berkeley_sockets) API to send and receive
SCION packets. csnet provides similar functionalities
to [snet (Go)](https://pkg.go.dev/github.com/scionproto/scion/pkg/snet), [PAN (Go)](https://pkg.go.dev/github.com/netsec-ethz/scion-apps/pkg/pan), [JPAN (Java)](https://github.com/scionproto-contrib/jpan)
and
[scion-rs (Rust)](https://github.com/MystenLabs/scion-rs).

### Feature Summary:

- Linux, MacOS and ESP32 support
- UDP over SCION
- QUIC over SCION (optional library, also on the ESP32), see [docs/quic.md](./docs/quic.md)
- SCMP (ICMP for SCION)
- Explicit SCION path selection
- Path selection policies
- Automatic DNS-based end-host bootstrapping
- SCION ping, traceroute and showpaths tools

To get started with csnet follow the building and installation instructions below and afterward continue with
the [Getting Started Guide](./docs/getting-started.md).

## Requirements

Building and installing the library and examples requires CMake 3.22 or newer
(download [here](https://cmake.org/download/)).

All the requirements for building the library and examples are fetched automatically with CMake and installed in the
workspace build directory, ensuring the rest of the system remains unaffected.

Running the examples (in `./examples`) additionally requires the following:

- a running local SCION Network (see [Local SCION Network Setup](#local-scion-network-setup) for setup instructions)
- some examples have additional requirements, consult the [README](./examples/README.md) for more information

Building the documentation (in `./docs`) requires:

- doxygen (download [here](https://www.doxygen.nl/download.html))
- graphviz (download [here](https://graphviz.org/download/))

## Building and Installation

Set up the CMake build directory in `./build-release` with

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_EXAMPLES=ON -DBUILD_TESTS=OFF -DBUILD_DOCS=OFF -B build-release
```

The following options exist:

- `BUILD_LIB`: build the library in `./lib`
- `BUILD_CMD`: build the command line tools in `./cmd`
- `BUILD_EXAMPLES`: build the examples in `./examples`.
- `BUILD_QUIC`: build the QUIC library in `./lib/quic` (`SCION_QUIC_TLS=picotls|quictls`), see
  [docs/quic.md](./docs/quic.md). Needed by the QUIC client example.
- `BUILD_TESTS`: build the tests in `./tests`. May also build the command line tools in `./cmd` that are required by the
  tests even if `DBUILD_CMD` is `OFF`.
- `BUILD_DOCS`: build the docs which are output to `./docs/api`.
- `BUILD_BENCHMARKS`: build the benchmarks in `./benchmarks`, see [Running the Benchmarks](#running-the-benchmarks).

Build everything with

```bash
cmake --build build-release
```

To install the library execute:

```bash
 cmake --install build-release --prefix "your installation directory"
```

Depending on the installation directory you might need to run the command with `sudo`.

The installation will produce the static libraries `lib/libscion.a`, `lib/libnghttp2.a`, `lib/libz.a`,
`lib/libprotobuf.a`,
`lib/libcurl.a`, the header files `include/scion/scion.h`, `include/scion/scion_path.h`,
`include/scion/scion_policy.h`, `include/scion/scion_scmp.h`, `include/scion/scion_selector.h`,
`include/scion/scion_timestamp.h` and `include/scion/scion_topology.h`, and the command-line tools `bin/ping`,
`bin/traceroute` and `bin/showpaths` in your installation directory. When using the library make sure to link against all the static
libraries produced by the installation.

### The API of the Control Plane

The function that creates the topology of the local AS chooses the API of the control plane that the library uses:

- `scion_topology_from_file()` uses the control service of the AS, with a topology file of the AS that
  `scion_bootstrap()` can fetch.
- `scion_topology_from_endhost_api()` uses the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html), which tells the library the
  routers of the AS, with its URL, `https://<host>[:<port>]` or `http://<host>[:<port>]`. Over
  https, the library verifies the certificate of the endhost API with the CA certificates of the system
  (`SSL_CERT_FILE`, or the CA bundle of the system; the certificate bundle of ESP-IDF on the ESP32), or with those of a
  PEM file with `scion_topology_from_endhost_api_with_ca()`. Plain http does not authenticate the endhost API, which
  must then be reached over a trusted network, such as the loopback interface of the host.

Only these functions refer to the code of their API, so a statically linked application contains only the APIs that it
uses: an application with only the endhost API does not contain nghttp2, zlib and curl, and one with only the topology
file does not contain the endhost API and its TLS.

## Local SCION Network Setup

Requirements:

- Linux, MacOS or WSL
- Go 1.23 or newer (download [here](https://go.dev/dl/))

To set up a local SCION Network execute the setup script in `scripts/setup-network.sh`. After successfully installing
it, the network can be started with `sudo scripts/run-testnet.sh`. Press `Ctrl+C` to shut down the test network.

## ESP32

EPS32 specific instructions can be found [here](./esp32/README.md).

## Library Development

### Requirements

Required tools:

- (optionally) `clang-format`: Code formatter we use.

The C code to talk to a control server is generated from the `.proto` files in `proto/` during the build. The protobuf
compiler `protoc` and its plugin `protoc-gen-c` are built together with the other dependencies, so they do not have to
be installed.

### Building in Debug Mode

To build the library in debug mode set up a CMake build directory with

```bash
cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_EXAMPLES=ON -DBUILD_TESTS=ON -DBUILD_DOCS=ON -B build-debug
```

and then to build everything run

```bash
cmake --build build-debug
```

You can also build a specific target with the following command

```bash
cmake --build cmake-build-debug --target TARGET
```

where `TARGET` is a valid CMake target defined in the project. Examples are:

- `doxygen` for the documentation
- `scion` for the library
- `ping` for the ping command line tool
- `traceroute` for the traceroute command line tool
- `showpaths` for the showpaths command line tool
- `udp_example` for the `udp.c` example
- `server_example` for the `server.c` example
- etc.

### Running the Tests Locally

Before running the tests locally, ensure the following requirements are met:

1. The local SCION network has been installed as explained [here](#local-scion-network-setup).
2. You have built all targets.
3. There is **no** local SCION network running at the moment.

To execute all the tests run:

```bash
sudo ctest --extra-verbose --output-on-failure --test-dir build-debug
```

To execute only the unit tests run:

```bash
sudo ctest --extra-verbose --output-on-failure -L unit --test-dir build-debug
```

To execute only the e2e tests run:

```bash
sudo ctest --extra-verbose --output-on-failure -L e2e --test-dir build-debug
```

> **Info**: The local SCION network will automatically start before the end-to-end tests run and shut down after they
> complete.

### Running the Benchmarks

The benchmarks use [Google Benchmark](https://github.com/google/benchmark) and need a C++ compiler. Build them in
Release mode, as the sanitizers of the Debug build change the results:

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCHMARKS=ON -B build-bench
cmake --build build-bench --target benchmarks
ctest --extra-verbose -L benchmark --test-dir build-bench
```

The benchmarks can also be run directly with `build-bench/benchmarks/benchmarks`, which takes the options of Google
Benchmark. For example, `--benchmark_filter=<regex>` runs only some of them, and `--benchmark_format=json` prints the
results as JSON. Two results can be compared with the `compare.py` script of Google Benchmark. The CI runs them with
`--benchmark_repetitions=5 --benchmark_report_aggregates_only=true` and reports the medians.

The CI runs the benchmarks on every pull request and shows how they compare with the last run on `main` in the summary
of the job.

The badge "csnet overhead" shows how much longer `scion_send_recv` takes than `udp_send_recv` with 1400 bytes on the
last run on `main`. Both send a packet over loopback and receive it, so the difference is the time csnet spends on a
packet on top of the UDP socket, for example to build and parse the SCION header. It is green below 30% and red above
50%, and shows "failing" when the benchmarks fail. Clicking it shows the results of all the sizes and of the earlier
runs on `main`.

### Releasing a New Version

A new release of the library can be created [here](https://github.com/scionproto-contrib/csnet/releases/new).

### Code Quality

To automatically format the code install `clang-format` and run

```
find . -iname "*.h" -o -iname "*.c"  | xargs clang-format -i
```

Entire files and directories are ignored by adding them to `.clang-format-ignore`
