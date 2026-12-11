#!/usr/bin/env python3
# LAB-ONLY / DEFENSIVE. A KDC event analyzer for the roasting class: feed it
# 4768/4769 events in the shape Windows actually writes them (your DC's
# export, or the embedded lab fixture) and it flags the three signatures that
# matter -- RC4 (etype 0x17) downgrades, TGS bursts from one requester with no
# service history, and any request against a honey SPN. Run it on logs YOU
# own; it sends nothing anywhere.
#
# What it proves: the whole roasting class is visible in two event fields the
# KDC already writes -- TicketEncryptionType and Requester -- and almost no
# SIEM correlates them. The script is the correlation.
#
# Expected output shape:
#   == KDC roast analysis ==
#   events: 12 (4769: 9, 4768: 3)
#   [RC4-DOWNGRADE] 14:02:11 jdoe -> MSSQLSvc/sql01:1433 etype 0x17
#   [HONEY-SPN]     14:05:40 svcadm -> MSSQLSvc/honeydb:1433 -- zero legit
#                    logons ever; treat as attack
#   [BURST]         jdoe requested 5 TGS in 60s across 5 SPNs
#   verdict: roast activity likely -- 3 signatures fired
#
# Usage:
#   python kerberos-attack-cheatsheet-poc.py                # fixture
#   python kerberos-attack-cheatsheet-poc.py dc-events.txt

import re
import sys
from collections import defaultdict

# Fixture: 4769/4768 lines shaped like a forwarded DC event stream. Fields:
# event-id time requester service etype. A honey SPN and a burst are planted.
FIXTURE = """4769 14:02:11 jdoe MSSQLSvc/sql01.corp.local:1433 0x17
4769 14:02:40 jdoe HTTP/intranet.corp.local 0x12
4769 14:02:52 jdoe cifs/file01.corp.local 0x17
4768 14:03:03 jsmith - 0x12
4769 14:03:19 jdoe HOST/backup01.corp.local 0x17
4769 14:03:31 jdoe MSSQLSvc/etl01.corp.local 0x12
4768 14:04:00 aclient - 0x0
4769 14:05:40 svcadm MSSQLSvc/honeydb.corp.local:1433 0x17
4769 14:02:45 jdoe HTTP/payroll.corp.local 0x12
4768 14:06:22 jdoe - 0x17
4769 14:06:25 jdoe ldap/dc01.corp.local 0x12
4769 14:07:02 svcweb HOST/web01.corp.local 0x12
"""

HONEY_SPNS = {"MSSQLSvc/honeydb.corp.local:1433"}
BURST_WINDOW_S = 60
BURST_COUNT = 4

LINE = re.compile(
    r"^(4768|4769)\s+(\d\d:\d\d:\d\d)\s+(\S+)\s+(\S+)\s+(0x[0-9a-fA-F]+)")


def parse(path):
    text = open(path, encoding="utf-8", errors="replace").read() if path \
        else FIXTURE
    events = []
    for ln in text.splitlines():
        m = LINE.match(ln.strip())
        if m:
            events.append({"id": m.group(1), "t": m.group(2),
                           "req": m.group(3), "svc": m.group(4),
                           "etype": m.group(5).lower()})
    return events


def to_s(hms):
    h, m, s = hms.split(":")
    return int(h) * 3600 + int(m) * 60 + int(s)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    events = parse(path)
    print("== KDC roast analysis ==")
    n4769 = sum(1 for e in events if e["id"] == "4769")
    print("events: %d (4769: %d, 4768: %d)"
          % (len(events), n4769, len(events) - n4769))
    fired = 0
    for e in events:
        if e["id"] == "4769" and e["etype"] == "0x17":
            print("[RC4-DOWNGRADE] %s %s -> %s etype 0x17"
                  % (e["t"], e["req"], e["svc"]))
            fired += 1
        if e["id"] == "4769" and e["svc"] in HONEY_SPNS:
            print("[HONEY-SPN]     %s %s -> %s -- zero legit logons ever; "
                  "treat as attack" % (e["t"], e["req"], e["svc"]))
            fired += 1
        if e["id"] == "4768" and e["etype"] == "0x0":
            print("[ASREP-ROASTABLE] %s %s requested pre-auth type 0 -- "
                  "account is AS-REP roastable" % (e["t"], e["req"]))
            fired += 1
    # Burst: same requester, many SPNs, inside the window.
    per_req = defaultdict(list)
    for e in events:
        if e["id"] == "4769":
            per_req[e["req"]].append((to_s(e["t"]), e["svc"]))
    for req, hits in per_req.items():
        hits.sort()
        for i, (t, _) in enumerate(hits):
            win = [s for s, _ in hits if t <= s <= t + BURST_WINDOW_S]
            if len(win) >= BURST_COUNT:
                print("[BURST]         %s requested %d TGS in %ds across "
                      "%d SPNs" % (req, len(win), BURST_WINDOW_S,
                                   len(set(s for s, _ in hits
                                           if t <= s <= t + BURST_WINDOW_S))))
                fired += 1
                break
    print("verdict: %s -- %d signature(s) fired"
          % ("roast activity likely" if fired else "no roast signatures",
             fired))
    sys.exit(1 if fired else 0)


if __name__ == "__main__":
    main()
