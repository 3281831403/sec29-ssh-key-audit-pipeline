"""Bench for sec29-ssh-key-audit-pipeline: every target next to its threshold.

Run from the repo root:  python tools/bench.py
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "src"))

from keyaud import BAND_AT, BANDS, GROUPS, pipeline  # noqa: E402

PACKAGE = "keyaud"
GROUP = "host"
FACET = "keytype"
GROUPS_KEY = "hosts"
FACETS_KEY = "keytypes"
TOP_KEY = "top_keytype"
SEED = 7
LARGE_SEED = 17
ASK_SEED = 31
CORPUS = 236
BAD = 16
ASKS = 22
CAPACITY = 4
LARGE_CORPUS = 2360
LARGE_BAD = 160
LARGE_ASKS = 200
BUDGET_INTAKE = 744
BUDGET_ASKS = 267
BUDGET_NARROW = 13
BUDGET_INTAKE_LARGE = 7437
BUDGET_ASKS_LARGE = 25653
CAP_BYTES = 19626
CAP_BYTES_LARGE = 197564

SEP = "|"
FIELDS = ("id", "host", "account", "keytype", "bits", "options", "comment")
REASONS = ("shape", "id", "host", "account", "keytype", "bits", "options", "comment")
FACET_VALUES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ssh-dss", "sk-ssh-ed25519@openssh.com")

SEP = "|"
CUTS = (58, 34, 16)
KEYTYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ssh-dss",
            "sk-ssh-ed25519@openssh.com")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,15}$")
HOST_RE = re.compile(r"^[a-z][a-z0-9-]{2,20}$")
OPTION_RE = re.compile(r"^[A-Za-z0-9@=,./:_-]+$")
COMMENT_RE = re.compile(r"^[A-Za-z0-9@._-]{1,40}$")

def _weak_key(rec):
    """True when the key material or its length is past its useful life."""
    if rec["keytype"] == "ssh-dss":
        return True
    if rec["keytype"] == "ssh-rsa" and int(rec["bits"]) < 3072:
        return True
    return rec["keytype"] == "ecdsa-sha2-nistp256" and int(rec["bits"]) < 256

ACCOUNTS = ("deploy", "root", "jenkins", "backup", "ops", "svc")
KEYTYPE_VALUES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ssh-dss",
                  "sk-ssh-ed25519@openssh.com")
OPTIONS = ("-", "from=10.0.0.0/8", "from=10.0.0.0/8,command=/usr/bin/backup",
           "restrict,no-pty", "from=192.168.4.0/24,no-agent-forwarding",
           "command=/opt/hook.sh", "expiry-time=20260101,from=10.0.0.0/8",
           "no-pty,no-port-forwarding")
COMMENTS = ("deploy@ci", "root@localhost", "jenkins@build", "-", "ops@bastion",
            "backup@nas")

def sample(rng, pos):
    keytype = rng.choice(KEYTYPE_VALUES)
    if keytype in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        bits = "0"
    elif keytype == "ecdsa-sha2-nistp256":
        bits = rng.choice(("256", "384", "521"))
    else:
        bits = rng.choice(("1024", "2048", "3072", "4096"))
    return {
        "host": GROUPS[pos % len(GROUPS)],
        "account": rng.choice(ACCOUNTS),
        "keytype": keytype,
        "bits": bits,
        "options": rng.choice(OPTIONS),
        "comment": rng.choice(COMMENTS),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["options"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "host":
        return dict(fields, host="HOST_01")
    if reason == "account":
        return dict(fields, account="Root User")
    if reason == "keytype":
        return dict(fields, keytype="ssh-rsa1")
    if reason == "bits":
        return dict(fields, bits="99999")
    if reason == "options":
        return dict(fields, options="from=10.0.0.0/8 command=/bin/x")
    if reason == "comment":
        return dict(fields, comment="ops user")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (58, 34, 16)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
    total = 0
    if _weak_key(rec):
        total += 35
    if rec["options"] == "-":
        total += 22
    if "command=" in rec["options"] and "from=" not in rec["options"]:
        total += 16
    if rec["comment"] in ("-", "root@localhost"):
        total += 14
    if rec["account"] == "root":
        total += 12
    if "no-pty" not in rec["options"] and "restrict" not in rec["options"]:
        total += 10
    return total


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 7:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not HOST_RE.match(parts[1]):
            reason = "host"
        elif not USER_RE.match(parts[2]):
            reason = "account"
        elif parts[3] not in KEYTYPES:
            reason = "keytype"
        elif not parts[4].isdigit() or not 0 <= int(parts[4]) <= 16384:
            reason = "bits"
        elif len(parts[5]) > 120 or (parts[5] != '-' and not OPTION_RE.match(parts[5])):
            reason = "options"
        elif not COMMENT_RE.match(parts[6]):
            reason = "comment"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["host"] = parts[1]
        rec["account"] = parts[2]
        rec["keytype"] = parts[3]
        rec["bits"] = parts[4]
        rec["options"] = parts[5]
        rec["comment"] = parts[6]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (-row['worst'], row['host'], BAND_AT[row['band']])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def mark(value, limit):
    return "ok" if value <= limit else "over"


def main():
    lines = make_lines(SEED, CORPUS, BAD)
    state = pipeline.open_batch(lines, CAPACITY)
    records, refused = ref_parse(lines)
    intake = state["meter"].units
    specs = specs_for(ASK_SEED, ASKS)
    wrong = 0
    for spec in specs:
        answer = pipeline.ask(state, spec)
        if answer["rows"] != ref_rows(records, spec):
            wrong += 1
    ask_units = state["meter"].units - intake
    narrow = pipeline.open_batch(list(lines), CAPACITY)
    floor = narrow["meter"].units
    pipeline.ask(narrow, spec_for(GROUPS[3], "*", "*", 0, 1))
    narrow_units = narrow["meter"].units - floor
    data = pipeline.dump(state)
    summary = pipeline.summary(state)
    seen = []
    for capacity in (0, 1, 3):
        probe = pipeline.open_batch(list(lines), capacity)
        seen.append([pipeline.ask(probe, spec)["rows"] for spec in specs[:4]])
    expected = [ref_rows(records, spec) for spec in specs[:4]]
    stable = seen[0] == seen[1] == seen[2] == expected
    again = pipeline.open_batch(list(lines), CAPACITY)
    plain = pipeline.dump(again)
    for spec in specs[:6]:
        pipeline.ask(again, spec)
    payload = json.loads(data)
    canonical = set(payload) == {"count", "bands", FACETS_KEY, "records"}
    ordered = (list(payload.get("bands", {})) == sorted(payload.get("bands", {}))
               and list(payload.get(FACETS_KEY, {})) == sorted(payload.get(FACETS_KEY, {})))
    settled = pipeline.dump(again) == plain and canonical and ordered
    large_lines = make_lines(LARGE_SEED, LARGE_CORPUS, LARGE_BAD)
    large = pipeline.open_batch(large_lines, CAPACITY)
    large_intake = large["meter"].units
    for spec in specs_for(ASK_SEED, LARGE_ASKS):
        pipeline.ask(large, spec)
    large_ask_units = large["meter"].units - large_intake
    large_bytes = len(pipeline.dump(large))
    print("sec29-ssh-key-audit-pipeline bench")
    print("lines=%d bad=%d accepted=%d refused=%d"
          % (len(lines), BAD, len(records), sum(refused.values())))
    print("intake=%d  cap=%d  %s" % (intake, BUDGET_INTAKE, mark(intake, BUDGET_INTAKE)))
    print("asks=%d  cap=%d  %s" % (ask_units, BUDGET_ASKS, mark(ask_units, BUDGET_ASKS)))
    print("narrow=%d  cap=%d  %s"
          % (narrow_units, BUDGET_NARROW, mark(narrow_units, BUDGET_NARROW)))
    print("dump=%d  cap=%d  %s" % (len(data), CAP_BYTES, mark(len(data), CAP_BYTES)))
    print("accuracy=%d/%d questions" % (ASKS - wrong, ASKS))
    print("consistency=%s" % ("ok" if stable else "bad"))
    print("determinism=%s" % ("ok" if settled else "bad"))
    print("summary_keys=%d/%d" % (len(summary), 9))
    print("large_intake=%d  cap=%d  %s"
          % (large_intake, BUDGET_INTAKE_LARGE, mark(large_intake, BUDGET_INTAKE_LARGE)))
    print("large_asks=%d  cap=%d  %s"
          % (large_ask_units, BUDGET_ASKS_LARGE, mark(large_ask_units, BUDGET_ASKS_LARGE)))
    print("large_dump=%d  cap=%d  %s"
          % (large_bytes, CAP_BYTES_LARGE, mark(large_bytes, CAP_BYTES_LARGE)))
    print("dump_keys=%s" % sorted(json.loads(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
