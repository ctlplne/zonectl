#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Hand the DNS answers that probectl measured to zonectl.

    probectl --json result latest | python3 probectl-sightings.py places.json ZONE...

places.json names the sensors by their agent ID, for example
{"0198c5b2-7a51-7cc0-b2f4-1f7a0c1d9e55": "Lisbon office"}. The zones are those of
the site. Results for other names, other record types and traces are left out,
and so are old ones, because probectl keeps the last result of a sensor that is
switched off. ZONECTL_TOKEN_FILE names a token with the role probe. It can only
report. Run this every minute, for example from a systemd timer. zonectl stores
a repeated answer once an hour.
"""
import datetime
import ipaddress
import json
import re
import subprocess
import sys

STATUSES = ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED")
UNANSWERED = ("i/o timeout", "deadline exceeded", "unreachable", "no route to host", "connection refused")
FRESH = datetime.timedelta(minutes=9)  # zonectl takes reports of the last 10 minutes


def server(text):
    """Write a server as address:port. Anything but an address has no place here."""
    host, _, port = text.rpartition(":")
    if not port.isdigit() or host.count(":") and not host.startswith("["):
        host, port = text, "53"
    address = ipaddress.ip_address(host.strip("[]"))
    return ("[%s]:%s" if address.version == 6 else "%s:%s") % (address, port)


def inside(name, zones):
    name = name.lower().rstrip(".")
    return any(name == z or name.endswith("." + z) for z in zones)


def fresh(text, now):
    """Read a time such as 2026-12-25T06:00:00.123456789Z."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", text)
    if not match:
        return False
    at = datetime.datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
    return now - at < FRESH


def sightings(items, places, zones, now):
    for r in items:
        a, name, agent = r.get("attributes") or {}, r.get("target") or "", r.get("agent_id") or ""
        kind = a.get("probectl.dns.qtype")
        if r.get("type") != "dns" or a.get("probectl.dns.mode") != "resolver" or kind not in ("A", "AAAA", "PTR"):
            continue
        if not inside(name, zones) or not agent or not fresh(r.get("observed_at") or "", now):
            continue
        status, answer, problem = a.get("probectl.dns.rcode"), a.get("probectl.dns.answer", ""), r.get("error", "")
        if not status and any(x in problem.lower() for x in UNANSWERED):
            status = "TIMEOUT"
        elif status not in STATUSES:
            print("%s %s was not measured: %s" % (name, kind, problem or status), file=sys.stderr)
            continue
        elif "…" in answer:
            print("%s %s has more values than probectl keeps" % (name, kind), file=sys.stderr)
            continue
        try:
            asked = server(a.get("probectl.dns.server", ""))
        except ValueError:
            print("%s %s was asked at a server without an address" % (name, kind), file=sys.stderr)
            continue
        # probectl writes "CNAME x., A 192.0.2.50". The last kind is the answer.
        values = [v.split(" ", 1)[1] for v in answer.split(", ") if v.startswith(kind + " ")]
        yield {
            "Location": places.get(agent, "probectl " + agent[:8]),
            "Server": asked,
            "Name": name,
            "Type": kind,
            "Status": status,
            "Values": " ".join(values) if status == "NOERROR" else "",
            "Observed": r["observed_at"],
        }


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: probectl-sightings.py places.json ZONE...")
    with open(sys.argv[1], encoding="utf-8") as f:
        places = json.load(f)
    zones = [z.lower().rstrip(".") for z in sys.argv[2:]]
    failed = False
    for x in sightings(json.load(sys.stdin).get("items") or [], places, zones, datetime.datetime.now(datetime.timezone.utc)):
        done = subprocess.run(["zonectl", "sighting", "-"], input=json.dumps(x), text=True, capture_output=True)
        if done.returncode:
            print("%s %s: %s %s" % (x["Name"], x["Type"], done.stderr.strip(), done.stdout.strip()), file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
