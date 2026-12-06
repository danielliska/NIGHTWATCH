"""Attack simulator: benign background noise with embedded attack scenarios.

Usage::

    from nightwatch.generator import generate
    lines = generate(minutes=120, scenarios=["night_owl", "glass_door"], seed=7)

Returns time-ordered :class:`~nightwatch.generator.formats.RawLine` objects
(raw log text + parser hint) ready for ingestion or writing to files.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from ..schema import utc_now
from .formats import RawLine
from .noise import generate_noise
from .scenarios import SCENARIOS, Scenario

FILE_NAMES = {
    "syslog": "auth.log",
    "web": "access.log",
    "windows": "windows.jsonl",
    "suricata": "eve.json",
    "auditd": "audit.log",
}


def generate(minutes: int = 120, scenarios: Optional[Sequence[str]] = None, seed: Optional[int] = None,
             noise_level: float = 1.0, end: Optional[datetime] = None) -> List[RawLine]:
    """Generate ``minutes`` of activity ending at ``end`` (default: now).

    Scenarios are spread evenly across the timeline so their alerts do not
    overlap in time and each one is easy to follow on the dashboard.
    """
    rng = random.Random(seed)
    end = end or utc_now()
    start = end - timedelta(minutes=minutes)
    chosen: List[Scenario] = []
    for sid in scenarios if scenarios is not None else list(SCENARIOS):
        if sid not in SCENARIOS:
            raise ValueError(f"unknown scenario '{sid}' (available: {', '.join(SCENARIOS)})")
        chosen.append(SCENARIOS[sid])

    lines: List[RawLine] = generate_noise(rng, start, minutes, noise_level) if noise_level > 0 else []

    if chosen:
        slot = minutes / len(chosen)
        for i, sc in enumerate(chosen):
            latest_start = max(0.0, slot - sc.duration_minutes)
            offset = i * slot + rng.uniform(0, latest_start * 0.5)
            lines.extend(sc.build(rng, start + timedelta(minutes=offset)))

    lines.sort(key=lambda ln: ln.ts)
    return lines


def write_files(lines: Iterable[RawLine], directory: str) -> Dict[str, str]:
    """Write lines into one file per source, like a real log collection."""
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    handles = {}
    paths: Dict[str, str] = {}
    try:
        for ln in lines:
            if ln.hint not in handles:
                p = out_dir / FILE_NAMES.get(ln.hint, ln.hint + ".log")
                handles[ln.hint] = p.open("w", encoding="utf-8")
                paths[ln.hint] = str(p)
            handles[ln.hint].write(ln.line + "\n")
    finally:
        for h in handles.values():
            h.close()
    return paths


def scenario_catalog() -> List[dict]:
    return [s.info() for s in SCENARIOS.values()]


__all__ = ["generate", "write_files", "scenario_catalog", "SCENARIOS", "RawLine"]
