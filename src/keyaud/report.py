"""Turning one batch state into the published summary."""

from __future__ import annotations

from . import BANDS


def _top(counts):
    """Most frequent facet value."""
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def build(state):
    """Return the published summary for one batch state."""
    table = state["index"]
    stats = state["stats"]
    keytypes = {}
    for rec in state["records"]:
        keytypes[rec["keytype"]] = keytypes.get(rec["keytype"], 0) + 1
    bands = {name: 0 for name in BANDS}
    for rec in state["records"]:
        bands[rec["band"]] += 1
    return {
        "records": table["count"],
        "hosts": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["rows"],
        "bands": bands,
        "keytypes": keytypes,
        "top_keytype": _top(keytypes),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines."""
    lines = ["records=%d" % summary["records"],
             "hosts=%d" % summary["hosts"],
             "refused=%d" % summary["refused"],
             "asks=%d" % summary["asks"],
             "rows=%d" % summary["rows"]]
    for band, count in summary["bands"].items():
        lines.append("band:%s=%d" % (band, count))
    for name, count in summary["keytypes"].items():
        lines.append("facet:%s=%d" % (name, count))
    lines.append("top_keytype=%s" % summary["top_keytype"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (cache["hits"], cache["misses"],
                                              cache["evictions"], cache["held"]))
    return "\n".join(lines)
