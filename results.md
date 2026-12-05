# Benchmark results

Last run on main: commit [84654d0](https://github.com/scionproto-contrib/csnet/commit/84654d01950bf84f283d9c5510a435228a373b26), [workflow run](https://github.com/scionproto-contrib/csnet/actions/runs/47499389073).

Each round sends a packet over loopback and receives it. The times are the medians of 5 runs. The
overhead is the time that csnet adds to a plain UDP socket, see
[Running the Benchmarks](https://github.com/scionproto-contrib/csnet#running-the-benchmarks).

| Size | csnet | UDP | Overhead |
|---:|---:|---:|---:|
| 64 B | 6184 ns | 5237 ns | +18% |
| 512 B | 6288 ns | 5288 ns | +19% |
| 1400 B | 6401 ns | 5315 ns | +20% |

## History

The overhead of the last 9 runs on main, the newest first. All of them are in
[history.csv](history.csv).

| Date | Commit | 64 B | 512 B | 1400 B |
|---|---|---:|---:|---:|
| [2026-12-05](https://github.com/scionproto-contrib/csnet/actions/runs/47499389073) | [84654d0](https://github.com/scionproto-contrib/csnet/commit/84654d01950bf84f283d9c5510a435228a373b26) | +18% | +19% | +20% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46659666748) | [0c3d185](https://github.com/scionproto-contrib/csnet/commit/0c3d18534173402041f45fc7dcab558636183299) | +10% | +14% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46647015893) | [6c7d607](https://github.com/scionproto-contrib/csnet/commit/6c7d6070750aa2d715db6afd82228bdb612b7d5e) | +13% | +14% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46636818740) | [af72e06](https://github.com/scionproto-contrib/csnet/commit/af72e0643965b86c3e342d28cfea39b4892236c6) | +15% | +18% | +18% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46618294404) | [09bd658](https://github.com/scionproto-contrib/csnet/commit/09bd65819fcdeb614e1d9d8630be667a8dc73ca6) | +16% | +16% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46608630287) | [837e9bd](https://github.com/scionproto-contrib/csnet/commit/837e9bd0b8aa83a69a3c9607a18dc3d7f234b48c) | +17% | +27% | +35% |
| [2026-11-27](https://github.com/scionproto-contrib/csnet/actions/runs/46019361180) | [eaffdd8](https://github.com/scionproto-contrib/csnet/commit/eaffdd8e3a73841b9ea233c93a7d5501337e68be) | +19% | +17% | +22% |
| [2026-11-26](https://github.com/scionproto-contrib/csnet/actions/runs/45830763767) | [ed865b6](https://github.com/scionproto-contrib/csnet/commit/ed865b6d3fde682cebc95ce65e6b89b42949b565) | +17% | +15% | +17% |
| [2026-11-26](https://github.com/scionproto-contrib/csnet/actions/runs/45825836034) | [de6b7c8](https://github.com/scionproto-contrib/csnet/commit/de6b7c8608a45c3229b260c5e6f12dfa85338019) | +17% | +17% | +18% |
