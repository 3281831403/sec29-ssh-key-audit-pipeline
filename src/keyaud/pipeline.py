"""End to end wiring for one authorized_keys audit."""

from __future__ import annotations

import json

from . import BANDS, Meter
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 4

DUMP_FIELDS = ("id", "host", "account", "keytype", "bits", "options", "comment")


def open_batch(lines, capacity=DEFAULT_CAPACITY):
    """Build the state one raw export is read into."""
    meter = Meter()
    records, refused = ingest_mod.read(lines, meter)
    table = index_mod.build(records, meter)
    return {
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity),
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": refused, "asks": 0, "served": 0, "rows": 0},
    }


def ask(state, spec):
    """Answer one question."""
    ok, why = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": why, "rows": []}
    rows = query_mod.run(state, spec, state["meter"])
    state["stats"]["asks"] += 1
    state["stats"]["served"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for one state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered summary for one state."""
    return report_mod.render(report_mod.build(state))


def dump(state):
    """Serialise the batch."""
    bands = {name: 0 for name in BANDS}
    for rec in state["records"]:
        bands[rec["band"]] += 1
    keytypes = {}
    for rec in state["records"]:
        keytypes[rec["keytype"]] = keytypes.get(rec["keytype"], 0) + 1
    payload = {
        "count": state["index"]["count"],
        "bands": {name: bands[name] for name in sorted(bands)},
        "keytypes": {name: keytypes[name] for name in sorted(keytypes)},
        "records": [[rec[name] for name in DUMP_FIELDS]
                    for rec in state["records"]],
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")
