# Benchmark results

Last run on main: commit [2d32876](https://github.com/scionproto-contrib/csnet/commit/2d32876fc5dd65cb45407996feb765ea600e4bcf), [workflow run](https://github.com/scionproto-contrib/csnet/actions/runs/50067723452).

Each round sends a packet over loopback and receives it. The times are the medians of 5 runs. The
overhead is the time that csnet adds to a plain UDP socket, see
[Running the Benchmarks](https://github.com/scionproto-contrib/csnet#running-the-benchmarks).

| Size | csnet | UDP | Overhead |
|---:|---:|---:|---:|
| 64 B | 1991 ns | 1614 ns | +23% |
| 512 B | 2046 ns | 1722 ns | +19% |
| 1400 B | 2140 ns | 1664 ns | +29% |

## History

The overhead of the last 19 runs on main, the newest first. All of them are in
[history.csv](history.csv).

| Date | Commit | 64 B | 512 B | 1400 B |
|---|---|---:|---:|---:|
| [2026-12-17](https://github.com/scionproto-contrib/csnet/actions/runs/50067723452) | [2d32876](https://github.com/scionproto-contrib/csnet/commit/2d32876fc5dd65cb45407996feb765ea600e4bcf) | +23% | +19% | +29% |
| [2026-12-15](https://github.com/scionproto-contrib/csnet/actions/runs/49532318125) | [3a54c40](https://github.com/scionproto-contrib/csnet/commit/3a54c40b31a4a32a4abdb97778f8336925e5764d) | +18% | +18% | +20% |
| [2026-12-14](https://github.com/scionproto-contrib/csnet/actions/runs/49280027434) | [261f403](https://github.com/scionproto-contrib/csnet/commit/261f403747eeec3f5cd2ba9228e37fdd23d63c34) | +16% | +17% | +22% |
| [2026-12-11](https://github.com/scionproto-contrib/csnet/actions/runs/48862915384) | [5687d50](https://github.com/scionproto-contrib/csnet/commit/5687d5010861087a36cd77b9ae52b569585690b3) | +22% | +23% | +25% |
| [2026-12-11](https://github.com/scionproto-contrib/csnet/actions/runs/48852215634) | [b10010d](https://github.com/scionproto-contrib/csnet/commit/b10010de0046d925a73a06764062a6e6369b10db) | +19% | +19% | +21% |
| [2026-12-10](https://github.com/scionproto-contrib/csnet/actions/runs/48586993405) | [2322b41](https://github.com/scionproto-contrib/csnet/commit/2322b414d36df0dd84f21f55198052c516721bb9) | +26% | +26% | +29% |
| [2026-12-10](https://github.com/scionproto-contrib/csnet/actions/runs/48557603391) | [3ca12b7](https://github.com/scionproto-contrib/csnet/commit/3ca12b710f12f8a7e2417b4de1a40e3c30ae0e7d) | +25% | +24% | +21% |
| [2026-12-09](https://github.com/scionproto-contrib/csnet/actions/runs/48054594551) | [2b23c28](https://github.com/scionproto-contrib/csnet/commit/2b23c28fd82b829ef9961a50b164dc11f93b4cdc) | +24% | +26% | +29% |
| [2026-12-09](https://github.com/scionproto-contrib/csnet/actions/runs/48054594551) | [2b23c28](https://github.com/scionproto-contrib/csnet/commit/2b23c28fd82b829ef9961a50b164dc11f93b4cdc) | +19% | +17% | +11% |
| [2026-12-08](https://github.com/scionproto-contrib/csnet/actions/runs/48054594551) | [2b23c28](https://github.com/scionproto-contrib/csnet/commit/2b23c28fd82b829ef9961a50b164dc11f93b4cdc) | +19% | +19% | +20% |
| [2026-12-05](https://github.com/scionproto-contrib/csnet/actions/runs/47499389073) | [84654d0](https://github.com/scionproto-contrib/csnet/commit/84654d01950bf84f283d9c5510a435228a373b26) | +18% | +19% | +20% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46659666748) | [0c3d185](https://github.com/scionproto-contrib/csnet/commit/0c3d18534173402041f45fc7dcab558636183299) | +10% | +14% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46647015893) | [6c7d607](https://github.com/scionproto-contrib/csnet/commit/6c7d6070750aa2d715db6afd82228bdb612b7d5e) | +13% | +14% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46636818740) | [af72e06](https://github.com/scionproto-contrib/csnet/commit/af72e0643965b86c3e342d28cfea39b4892236c6) | +15% | +18% | +18% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46618294404) | [09bd658](https://github.com/scionproto-contrib/csnet/commit/09bd65819fcdeb614e1d9d8630be667a8dc73ca6) | +16% | +16% | +16% |
| [2026-12-01](https://github.com/scionproto-contrib/csnet/actions/runs/46608630287) | [837e9bd](https://github.com/scionproto-contrib/csnet/commit/837e9bd0b8aa83a69a3c9607a18dc3d7f234b48c) | +17% | +27% | +35% |
| [2026-11-27](https://github.com/scionproto-contrib/csnet/actions/runs/46019361180) | [eaffdd8](https://github.com/scionproto-contrib/csnet/commit/eaffdd8e3a73841b9ea233c93a7d5501337e68be) | +19% | +17% | +22% |
| [2026-11-26](https://github.com/scionproto-contrib/csnet/actions/runs/45830763767) | [ed865b6](https://github.com/scionproto-contrib/csnet/commit/ed865b6d3fde682cebc95ce65e6b89b42949b565) | +17% | +15% | +17% |
| [2026-11-26](https://github.com/scionproto-contrib/csnet/actions/runs/45825836034) | [de6b7c8](https://github.com/scionproto-contrib/csnet/commit/de6b7c8608a45c3229b260c5e6f12dfa85338019) | +17% | +17% | +18% |
