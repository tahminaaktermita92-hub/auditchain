"""Two-way transaction reconciliation whose result can be written to the ledger.

Matches a book-side list (for example ERP cash entries) against a bank-side
list in three passes: exact reference, then amount + date within a tolerance,
and leaves the remainder as breaks. Amounts are handled as integer cents so
that no match depends on floating-point rounding.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Dict, Iterable, List, Mapping, Optional

from .ledger import Ledger, fingerprint


@dataclass(frozen=True)
class Txn:
    id: str
    date: date
    amount_cents: int
    reference: str = ""

    @staticmethod
    def parse(row: Mapping[str, str], id_col="id", date_col="date", amount_col="amount", ref_col="reference") -> "Txn":
        try:
            cents = int((Decimal(str(row[amount_col]).replace(",", "").strip()) * 100).to_integral_value())
        except (InvalidOperation, KeyError) as exc:
            raise ValueError(f"bad amount in row {dict(row)!r}") from exc
        d = datetime.strptime(str(row[date_col]).strip()[:10], "%Y-%m-%d").date()
        return Txn(str(row[id_col]).strip(), d, cents, str(row.get(ref_col, "") or "").strip())


@dataclass
class Match:
    book_id: str
    bank_id: str
    rule: str  # "reference" or "amount_date"
    day_gap: int


@dataclass
class Result:
    matches: List[Match] = field(default_factory=list)
    unmatched_book: List[Txn] = field(default_factory=list)
    unmatched_bank: List[Txn] = field(default_factory=list)
    amount_mismatches: List[Dict[str, object]] = field(default_factory=list)

    @property
    def balanced(self) -> bool:
        return not (self.unmatched_book or self.unmatched_bank or self.amount_mismatches)

    def summary(self) -> Dict[str, object]:
        return {
            "matched": len(self.matches),
            "matched_by_reference": sum(m.rule == "reference" for m in self.matches),
            "matched_by_amount_date": sum(m.rule == "amount_date" for m in self.matches),
            "unmatched_book": len(self.unmatched_book),
            "unmatched_bank": len(self.unmatched_bank),
            "amount_mismatches": len(self.amount_mismatches),
            "unmatched_book_cents": sum(t.amount_cents for t in self.unmatched_book),
            "unmatched_bank_cents": sum(t.amount_cents for t in self.unmatched_bank),
            "balanced": self.balanced,
        }


def load_csv(path: str, **cols) -> List[Txn]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [Txn.parse(r, **cols) for r in csv.DictReader(fh)]


def reconcile(book: Iterable[Txn], bank: Iterable[Txn], date_tolerance_days: int = 3) -> Result:
    book, bank = list(book), list(bank)
    for side, name in ((book, "book"), (bank, "bank")):
        ids = [t.id for t in side]
        if len(ids) != len(set(ids)):
            raise ValueError(f"duplicate transaction ids on the {name} side")
    res = Result()
    used_book, used_bank = set(), set()

    # pass 1: same non-empty reference (must be unique on both sides to count)
    def by_ref(side):
        out: Dict[str, List[Txn]] = {}
        for t in side:
            if t.reference:
                out.setdefault(t.reference, []).append(t)
        return out

    book_ref, bank_ref = by_ref(book), by_ref(bank)
    for ref, bs in book_ref.items():
        ks = bank_ref.get(ref, [])
        if len(bs) == 1 and len(ks) == 1:
            b, k = bs[0], ks[0]
            if b.amount_cents == k.amount_cents:
                res.matches.append(Match(b.id, k.id, "reference", abs((b.date - k.date).days)))
            else:
                res.amount_mismatches.append({"reference": ref, "book_id": b.id, "bank_id": k.id,
                                              "book_cents": b.amount_cents, "bank_cents": k.amount_cents,
                                              "difference_cents": b.amount_cents - k.amount_cents})
            used_book.add(b.id); used_bank.add(k.id)

    # pass 2: same amount, nearest date within tolerance (earliest book entry first)
    candidates: Dict[int, List[Txn]] = {}
    for k in bank:
        if k.id not in used_bank:
            candidates.setdefault(k.amount_cents, []).append(k)
    for b in sorted((t for t in book if t.id not in used_book), key=lambda t: (t.date, t.id)):
        pool = [k for k in candidates.get(b.amount_cents, []) if k.id not in used_bank
                and abs((k.date - b.date).days) <= date_tolerance_days]
        if pool:
            k = min(pool, key=lambda t: (abs((t.date - b.date).days), t.date, t.id))
            res.matches.append(Match(b.id, k.id, "amount_date", abs((k.date - b.date).days)))
            used_book.add(b.id); used_bank.add(k.id)

    res.unmatched_book = [t for t in book if t.id not in used_book]
    res.unmatched_bank = [t for t in bank if t.id not in used_bank]
    return res


def log_reconciliation(ledger: Ledger, result: Result, book: Iterable[Txn], bank: Iterable[Txn], period: str,
                       actor: str = "reconciler", date_tolerance_days: Optional[int] = None):
    """Write one ``reconciliation`` entry: the summary, the breaks, and fingerprints of both input files."""
    def fp(side):
        return fingerprint({"rows": sorted([t.id, t.date.isoformat(), t.amount_cents, t.reference] for t in side)})

    payload = {
        "period": period,
        "book_fingerprint": fp(book),
        "bank_fingerprint": fp(bank),
        "summary": result.summary(),
        "unmatched_book": [t.id for t in result.unmatched_book],
        "unmatched_bank": [t.id for t in result.unmatched_bank],
        "amount_mismatches": result.amount_mismatches,
    }
    if date_tolerance_days is not None:
        payload["date_tolerance_days"] = date_tolerance_days
    return ledger.append("reconciliation", payload, actor=actor)
