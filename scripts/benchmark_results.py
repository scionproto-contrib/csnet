#!/usr/bin/env python3
# Copyright 2026 ETH Zurich
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Creates the benchmark badge and results.md from a run of the benchmarks on main, and adds the run to the history.

The badge job of the benchmarks workflow runs it. The history is a CSV file with one row per run on main, which is kept
on the branch badges together with the badge and results.md.
"""

import argparse
import csv
import json
import os
from datetime import datetime, timezone

SIZES = (64, 512, 1400)
FIELDS = ["date", "commit", "run"] + [f"{name}_{size}" for size in SIZES for name in ("csnet", "udp")]
# The number of runs that results.md shows, the history keeps all of them
SHOWN_RUNS = 50


def read_times(path):
    """The median times of the benchmarks, which run several times (single runs count as their own median)."""
    with open(path) as f:
        benchmarks = json.load(f)["benchmarks"]
    return {b["run_name"]: b["real_time"] for b in benchmarks if b.get("aggregate_name", "median") == "median"}


def read_history(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def write_history(path, rows):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def overhead(row, size):
    return float(row[f"csnet_{size}"]) / float(row[f"udp_{size}"]) - 1


def history_lines(rows, repo):
    if not rows:
        return []

    lines = [
        "",
        "## History",
        "",
        f"The overhead of the last {min(len(rows), SHOWN_RUNS)} runs on main, the newest first. All of them are in",
        "[history.csv](history.csv).",
        "",
        "| Date | Commit | " + " | ".join(f"{size} B" for size in SIZES) + " |",
        "|---|---|" + "---:|" * len(SIZES),
    ]
    for row in reversed(rows[-SHOWN_RUNS:]):
        commit = f"[{row['commit'][:7]}]({repo}/commit/{row['commit']})"
        date = f"[{row['date'][:10]}]({repo}/actions/runs/{row['run']})"
        lines.append(f"| {date} | {commit} | " + " | ".join(f"{overhead(row, size):+.0%}" for size in SIZES) + " |")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", help="the JSON output of the benchmarks, left out if they failed")
    parser.add_argument("--history", required=True, help="the CSV file of the history, which the run is added to")
    parser.add_argument("--badge", required=True, help="the JSON file of the badge to write")
    parser.add_argument("--markdown", required=True, help="the results.md to write")
    args = parser.parse_args()

    sha = os.environ["GITHUB_SHA"]
    repo = f'{os.environ["GITHUB_SERVER_URL"]}/{os.environ["GITHUB_REPOSITORY"]}'
    run_id = os.environ["GITHUB_RUN_ID"]
    run = f"{repo}/actions/runs/{run_id}"
    commit = f"[{sha[:7]}]({repo}/commit/{sha})"

    rows = read_history(args.history)
    lines = ["# Benchmark results", ""]
    if args.results:
        times = read_times(args.results)
        row = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "commit": sha, "run": run_id}
        for size in SIZES:
            row[f"csnet_{size}"] = f'{times[f"scion_send_recv/{size}"]:.0f}'
            row[f"udp_{size}"] = f'{times[f"udp_send_recv/{size}"]:.0f}'
        rows.append(row)

        message = f"{overhead(row, 1400):+.0%}"
        color = "brightgreen" if overhead(row, 1400) < 0.3 else "yellow" if overhead(row, 1400) < 0.5 else "red"
        lines += [
            f"Last run on main: commit {commit}, [workflow run]({run}).",
            "",
            "Each round sends a packet over loopback and receives it. The times are the medians of 5 runs. The",
            "overhead is the time that csnet adds to a plain UDP socket, see",
            f"[Running the Benchmarks]({repo}#running-the-benchmarks).",
            "",
            "| Size | csnet | UDP | Overhead |",
            "|---:|---:|---:|---:|",
        ]
        for size in SIZES:
            lines.append(
                f'| {size} B | {row[f"csnet_{size}"]} ns | {row[f"udp_{size}"]} ns | {overhead(row, size):+.0%} |'
            )
    else:
        message = "failing"
        color = "red"
        lines.append(f"The benchmarks failed on commit {commit}, see the [workflow run]({run}).")

    lines += history_lines(rows, repo)

    write_history(args.history, rows)
    badge = {"schemaVersion": 1, "label": "csnet overhead", "message": message, "color": color}
    with open(args.badge, "w") as f:
        json.dump(badge, f)
    with open(args.markdown, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
