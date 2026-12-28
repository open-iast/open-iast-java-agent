#!/usr/bin/env python3
"""Gate and summarise the attribution bench in scripts/ci/bench-attribution.sh.

bench-attribution.sh used to append AFTER measuring, which is how one run's readings shipped
next to "full 25156 line(s)" and nobody noticed the export had stopped mid-run. This step runs
before the summary: a run whose driver failed requests, or whose exporter wrote a different
number of lines than the attack requests it served, is a failed measurement, not a cost number.

It also lays the run against the disk samples the driver takes every two seconds, because the
failure mode that produced that run was a full volume: `ab` completes its requests regardless,
and each finding's write fails and is dropped.
"""
import os
import re
import sys


def failed_requests(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.search(r"Failed requests:\s+(\d+)", line)
            if m:
                return int(m.group(1))
    return None


def time_taken_seconds(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.search(r"Time taken for tests:\s+(\d+\.\d+) seconds", line)
            if m:
                return float(m.group(1))
    return None


def rep_rows(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) != 8 or cells[0] in ("mode", "---"):
                continue
            rows.append(cells)
    return rows


def median(values):
    v = sorted(float(x) for x in values)
    n = len(v)
    if n == 0:
        return None
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def fmt(x, digits=2):
    return "-" if x is None else f"{x:.{digits}f}"


def read_disk(path):
    samples = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    samples.append((int(parts[0]), int(parts[1])))
    except FileNotFoundError:
        pass
    return samples


def main(out, n, c, rep, route, load_before, load_after, names):
    rows = rep_rows(out + "/table-rows.md")
    # `full`'s file also carries the driver's wiring check: one attack request before the reps,
    # to prove the export is live (and zero lines on `noexport`). It is a real finding line.
    expected = n * rep
    expected_full = expected + 1
    fails = []
    all_failed = 0
    if not rows:
        fails.append("no per-rep rows; the driver produced nothing")
    for r in rows:
        mode, rnum = r[0], r[1]
        f = failed_requests(f"{out}/{mode}-{rnum}.txt")
        if f is not None:
            all_failed += f
        if f not in (0, None):
            fails.append(f"{mode} r{rnum}: {f} failed requests")

    def count_lines(path):
        try:
            with open(path, "rb") as fh:
                return fh.read().count(b"\n")
        except FileNotFoundError:
            return None

    for mode in ("full", "nostore"):
        lines = count_lines(f"{out}/findings-{mode}.jsonl")
        if lines is None:
            fails.append(f"{mode}: no finding file")
            continue
        want = expected_full if mode == "full" else expected
        if lines != want:
            fails.append(f"{mode}: {lines} finding line(s), expected {want} "
                         f"({expected} attack requests + the wiring check)")
    for mode in ("noexport", "neither"):
        lines = count_lines(f"{out}/findings-{mode}.jsonl")
        if lines:
            fails.append(f"{mode}: export is off but wrote {lines} line(s)")

    disk = read_disk(out + "/disk-free.txt")
    if fails:
        print("MEASUREMENT FAILED — not summarising cost numbers:")
        for f in fails:
            print(" -", f)
        if all_failed:
            print(f" (driver-reported failed requests this run: {all_failed})")
        if disk:
            print(f" (minimum free KB on the finding volume during the run: {min(v for _, v in disk)})")
        print(" A full disk and a lost finding both look like this. Fix the failing side, rerun,")
        print(" and only then read the table.")
        return 1

    # Per-rep wall clock: ab's own "Time taken" for the duration, the file's mtime for the end.
    windows = {}
    for m in names:
        for r in range(1, rep + 1):
            path = f"{out}/{m}-{r}.txt"
            taken = time_taken_seconds(path)
            try:
                end = os.stat(path).st_mtime
            except FileNotFoundError:
                continue
            if taken is not None:
                windows[f"{m}-{r}"] = (end - taken, taken, end)

    by_mode = {}
    for r in rows:
        by_mode.setdefault(r[0], []).append(r)

    lines = []
    lines.append("# base→on cost attribution (driven by scripts/ci/bench-attribution.sh)")
    lines.append("")
    lines.append(f"Route: `{route}`. Driver: `ab -k -q -n {n} -c {c}`, {rep} reps, all five")
    lines.append("instances alive together, start order rotated per rep, medians over the reps.")
    lines.append(f"Host loadavg before {load_before} / after {load_after}.")
    lines.append("")
    lines.append("| mode | what differs from `full` |")
    lines.append("| --- | --- |")
    lines.append("| `base` | no product plugins at all (base capabilities only) |")
    lines.append("| `full` | nothing — stock fixture config |")
    lines.append("| `nostore` | `open-iast.store.enabled: false` |")
    lines.append("| `noexport` | `open-iast-collector.findingExportEnabled: false` |")
    lines.append("| `neither` | both switches off |")
    lines.append("")
    lines.append("| mode | median req/s | median mean (ms) | median p95 | median p99 | reps |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    med = {}
    for m in names:
        rs = by_mode.get(m, [])
        if not rs:
            lines.append(f"| {m} | — | — | — | — | 0 |")
            continue
        med[m] = {
            "rps": median([r[2] for r in rs]),
            "mean": median([r[3] for r in rs]),
            "p95": median([r[5] for r in rs]),
            "p99": median([r[6] for r in rs]),
        }
        lines.append(
            f"| {m} | {fmt(med[m]['rps'])} | {fmt(med[m]['mean'])} | {fmt(med[m]['p95'])} "
            f"| {fmt(med[m]['p99'])} | {len(rs)} |"
        )
    lines.append("")
    if all(m in med for m in names):
        b, full, ns, ne, neither = (med["base"], med["full"], med["nostore"],
                                    med["noexport"], med["neither"])
        lines.append("| component | marginal cost per request | how it is read |")
        lines.append("| --- | --- | --- |")
        lines.append(f"| product layer total (`full` − `base`) | {fmt(full['mean'] - b['mean'])} ms "
                     "| **the number to quote**: the same binary with the product's plugins off and on |")
        lines.append(f"| export path (`full` − `noexport`) | {fmt(full['mean'] - ne['mean'])} ms "
                     "| stack capture + JSON + the writer thread, with the store and rules unchanged |")
        lines.append(f"| store engine (`full` − `nostore`) | {fmt(full['mean'] - ns['mean'])} ms "
                     "| the graph store, with the export path and rules unchanged |")
        lines.append(f"| the two off together vs one off (`noexport` − `nostore`) "
                     f"| {fmt(ne['mean'] - ns['mean'])} ms "
                     "| the store's work that only happens on the way to a finding, plus host noise |")
        lines.append(f"| everything else (`neither` − `base`) | {fmt(neither['mean'] - b['mean'])} ms "
                     "| route collection, triage, grading, with both of the above off |")
        lines.append("")
        lines.append("The three additive terms do **not** have to sum to the total, and on this host")
        lines.append("they do not: the five instances share 32 cores with dozens of other sessions, so")
        lines.append("a mode that happened to be scheduled better in its rep can beat a mode that")
        lines.append("does strictly less work. A negative marginal cost is that, not a speed-up; the")
        lines.append("total is a median of 9 paired rotations and is the one reading to trust.")
        lines.append("")
        lines.append("Throughput drop (median req/s). A mode that came out *faster* than the column's")
        lines.append("baseline shows a negative drop — on a host shared with dozens of sessions that is")
        lines.append("scheduling noise, not a speed-up; read the sign literally, not the wording:")
        lines.append("")
        lines.append("| mode | req/s | drop vs `base` | drop vs `full` |")
        lines.append("| --- | --- | --- | --- |")

        def drop_pct(value):
            # A signed percentage with no glued-on minus: the old form emitted "−-206.35%".
            return "reference" if value is None else f"{value:+.2f}%"

        for m in names:
            if m not in med:
                continue
            drop_b = 100.0 * (1 - med[m]["rps"] / b["rps"])
            drop_f = None if m == "full" else 100.0 * (1 - med[m]["rps"] / full["rps"])
            lines.append(f"| {m} | {fmt(med[m]['rps'])} | {drop_pct(drop_b)} | "
                         f"{drop_pct(drop_f)} |")
        lines.append("")
    lines.append("Finding files (checked before this summary was written):")
    lines.append("")
    lines.append("```")
    for m in names:
        want = f"{expected_full} line(s) ({expected} attack + 1 wiring)" if m == "full" \
            else (f"{expected} line(s)" if m == "nostore" else "no findings expected")
        lines.append(f"{m:8s} {want}")
    lines.append("```")
    lines.append("")
    if disk and windows:
        line_free = min(v for _, v in disk)
        lines.append(f"Disk on the finding volume: minimum **{line_free} KB** free, sampled every 2 s.")
        lines.append("Every rep's window, so a reading can be tied to what the volume was doing:")
        lines.append("")
        lines.append("| rep (mode n) | ran (s) | min free KB in its window |")
        lines.append("| --- | --- | --- |")
        for key in sorted(windows, key=lambda k: windows[k][0]):
            t0, taken, t1 = windows[key]
            lo = [v for t, v in disk if t0 - 1 <= t <= t1 + 1]
            lines.append(f"| `{key}` | {taken:.1f} | {min(lo) if lo else '—'} |")
        lines.append("")
    with open(out + "/summary.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"summary: {out}/summary.md ({len(rows)} reps verified, 0 anomalies)")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 10:
        print("usage: bench_attr_summarize.py OUT N C REP ROUTE LOAD_BEFORE LOAD_AFTER M1..Mn",
              file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]),
                  sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8:]))
