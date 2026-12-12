"""Validating and answering one question."""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS, Meter
from .ingest import KEYTYPES

KEYS = ("host", "band", "facet", "floor", "limit")


def check(spec):
    """Return (ok, reason); a refused question touches nothing."""
    if not isinstance(spec, dict) or set(spec) != set(KEYS):
        return False, "shape"
    group = spec["host"]
    band = spec["band"]
    facet = spec["facet"]
    floor = spec["floor"]
    limit = spec["limit"]
    if not isinstance(group, str) or (group != "*" and group not in GROUPS):
        return False, "group"
    if not isinstance(band, str) or (band != "*" and band not in BANDS):
        return False, "band"
    if not isinstance(facet, str) or (facet != "*" and facet not in KEYTYPES):
        return False, "facet"
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 130:
        return False, "floor"
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def _key_of(spec):
    return (spec["host"], spec["band"], spec["facet"],
            spec["floor"], spec["limit"])


def run(state, spec, meter):
    """Return the rows one question asks for."""
    kept = state["keeper"].get(_key_of(spec))
    if kept is not None:
        return [dict(row) for row in kept]
    names = GROUPS if spec["host"] == "*" else (spec["host"],)
    cells = {}
    for name in names:
        bucket = state["index"]["buckets"].get(name, ())
        meter.spend(len(bucket))
        for record_id in bucket:
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["keytype"] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {"host": name, "band": rec["band"], "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=lambda row: (-row["worst"], row["host"], BAND_AT[row["band"]]))
    rows = rows[: spec["limit"]]
    state["keeper"].put(_key_of(spec), rows)
    return [dict(row) for row in rows]
