"""Reading one raw authorized_keys audit export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
"""

from __future__ import annotations

import re

from . import Meter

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

def _refuse(parts):
    if len(parts) != 7:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not HOST_RE.match(parts[1]):
        return "host"
    elif not USER_RE.match(parts[2]):
        return "account"
    elif parts[3] not in KEYTYPES:
        return "keytype"
    elif not parts[4].isdigit() or not 0 <= int(parts[4]) <= 16384:
        return "bits"
    elif len(parts[5]) > 120 or (parts[5] != '-' and not OPTION_RE.match(parts[5])):
        return "options"
    elif not COMMENT_RE.match(parts[6]):
        return "comment"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"

SCORING = (
    (35, lambda rec: _weak_key(rec)),
    (22, lambda rec: rec["options"] == "-"),
    (16, lambda rec: "command=" in rec["options"] and "from=" not in rec["options"]),
    (14, lambda rec: rec["comment"] in ("-", "root@localhost")),
    (12, lambda rec: rec["account"] == "root"),
    (10, lambda rec: "no-pty" not in rec["options"] and "restrict" not in rec["options"]),
)


def _score(rec):
    total = 0
    for points, hit in SCORING:
        if hit(rec):
            total += points
    return total


def _shape(parts):
    rec = {"id": int(parts[0])}
    rec["host"] = parts[1]
    rec["account"] = parts[2]
    rec["keytype"] = parts[3]
    rec["bits"] = parts[4]
    rec["options"] = parts[5]
    rec["comment"] = parts[6]
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally."""
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(1)
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
    return records, refused
