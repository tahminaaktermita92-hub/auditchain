"""Command line: append, verify, head, show, reconcile, demo."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .ledger import Ledger
from .reconcile import load_csv, log_reconciliation, reconcile


def _ledger(a) -> Ledger:
    return Ledger(a.ledger, key=os.environ.get("AUDITCHAIN_KEY") or None)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="auditchain",
        description="Tamper-evident audit ledger. Set AUDITCHAIN_KEY to add and check HMAC tags.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("append", help="append one entry")
    p.add_argument("ledger"); p.add_argument("event"); p.add_argument("payload", help="JSON object")
    p.add_argument("--actor", default="cli")

    p = sub.add_parser("verify", help="check the whole chain; exit 1 if it is broken")
    p.add_argument("ledger"); p.add_argument("--expect-head", help="head hash saved earlier outside the system")

    p = sub.add_parser("head", help="print the current head hash")
    p.add_argument("ledger")

    p = sub.add_parser("show", help="print entries")
    p.add_argument("ledger"); p.add_argument("--event"); p.add_argument("--last", type=int)

    p = sub.add_parser("reconcile", help="match book and bank CSVs (id,date,amount,reference) and log the result")
    p.add_argument("ledger"); p.add_argument("book_csv"); p.add_argument("bank_csv")
    p.add_argument("--period", required=True); p.add_argument("--tolerance-days", type=int, default=3)
    p.add_argument("--actor", default="reconciler")

    p = sub.add_parser("demo", help="write a small ledger, then show that tampering is detected")
    p.add_argument("ledger")

    a = ap.parse_args(argv)
    led = _ledger(a)

    if a.cmd == "append":
        payload = json.loads(a.payload)
        if not isinstance(payload, dict):
            ap.error("payload must be a JSON object")
        e = led.append(a.event, payload, actor=a.actor)
        print(f"{e.index} {e.hash}")
        return 0
    if a.cmd == "verify":
        v = led.verify(expected_head=a.expect_head)
        print(json.dumps(v.to_dict(), indent=2))
        return 0 if v.ok else 1
    if a.cmd == "head":
        print(led.head())
        return 0
    if a.cmd == "show":
        rows = [e for e in led if not a.event or e.event == a.event]
        for e in rows[-a.last:] if a.last else rows:
            print(json.dumps(e.to_dict(), ensure_ascii=False))
        return 0
    if a.cmd == "reconcile":
        book, bank = load_csv(a.book_csv), load_csv(a.bank_csv)
        res = reconcile(book, bank, a.tolerance_days)
        e = log_reconciliation(led, res, book, bank, a.period, actor=a.actor, date_tolerance_days=a.tolerance_days)
        print(json.dumps({**res.summary(), "ledger_index": e.index, "ledger_hash": e.hash}, indent=2))
        return 0 if res.balanced else 2
    if a.cmd == "demo":
        if os.path.exists(a.ledger):
            print(f"{a.ledger} already exists; choose a new file for the demo", file=sys.stderr)
            return 1
        d = led.record_decision("credit-gbm", "1.4.0", {"income": 52000, "dti": 0.41}, 0.37, "declined",
                                ["Income insufficient for amount of existing debt obligations"], subject_ref="APP-1001")
        led.record_decision("credit-gbm", "1.4.0", {"income": 91000, "dti": 0.18}, 0.06, "approved", subject_ref="APP-1002")
        led.record_override(d.index, "approved", "Verified additional income; policy 4.2 exception", actor="underwriter-17")
        print("3 entries written:", led.verify().to_dict())
        lines = open(a.ledger, encoding="utf-8").read().splitlines()
        lines[0] = lines[0].replace('"declined"', '"approved"')
        open(a.ledger, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
        print("after editing entry 0 on disk:", led.verify().to_dict())
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
