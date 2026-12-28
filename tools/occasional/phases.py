"""Report startup, historical and late Java timings from the same validated JVMs."""

from contextlib import contextmanager
import csv
import statistics

# No large dictionaries or synthetic controls in the automatic selection.
PRESET = {"subtitles-zh": 1200, "sherlock-miss": 12000}


def plan(select, scans):
    if scans is not None:
        if not select:
            raise ValueError("Supply --select explicitly with --phase-scans")
        if not 144 <= scans <= 2**31 - 1:
            raise ValueError("Use at least 144 scans, within the Java array index range")
        return dict.fromkeys(select, scans)
    names = select or PRESET
    if any(name not in PRESET for name in names):
        raise ValueError("Supply --phase-scans for workloads outside the phase preset")
    return {name: PRESET[name] for name in names}


def durations(metrics):
    """Nanoseconds within one fork. Total costs are summed before aggregation."""
    setup = metrics["registration_ns"]
    t = metrics["times_ns"]
    first_twelve = sum(t[:12])
    return {
        "setup": setup,
        "first": t[0],
        "setup_plus_first": setup + t[0],
        "scans_4_12": statistics.median(t[3:12]),
        "first_12_total": first_twelve,
        "setup_plus_12": setup + first_twelve,
        "scans_26_44": statistics.median(t[25:44]),
        "last_100": statistics.median(t[-100:]),
        "full_total": sum(t),
    }


@contextmanager
def table(path, header):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8", newline="") as f:
        out = csv.writer(f)
        out.writerow(header.split())
        yield out
    temporary.replace(path)


def spread(times):
    return (statistics.median(times) / 1e6, min(times) / 1e6, max(times) / 1e6)


def write(out, settings, measurements):
    """Omit an entire case/engine pair if even one fork was rejected."""
    key = "case engine scans "
    stats = " median_ms min_ms max_ms"
    with (
        table(out / "phases.csv", key + "forks phase" + stats) as summary,
        table(out / "phase-forks.csv", key + "fork phase ms") as forks,
        table(out / "curve.csv", key + "forks scan" + stats) as curve,
    ):
        for (case, engine), records in sorted(measurements.items()):
            if len(records) != settings["forks"]:
                continue
            identity = [case, engine, settings["phase_scans"][case]]
            rows = [durations(metrics) for metrics in records]
            for phase in rows[0]:
                samples = [row[phase] for row in rows]
                for fork, ns in enumerate(samples):
                    forks.writerow([*identity, fork, phase, ns / 1e6])
                summary.writerow([*identity, len(records), phase, *spread(samples)])
            scans = zip(*(r["times_ns"] for r in records), strict=True)
            for scan, samples in enumerate(scans, start=1):
                curve.writerow([*identity, len(records), scan, *spread(samples)])
