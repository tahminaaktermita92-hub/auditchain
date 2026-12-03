"""Append-only, hash-chained audit ledger stored as JSON Lines.

Each entry commits to the one before it:

    hash_i = SHA-256( canonical_json({index, timestamp, actor, event, payload, prev_hash}) )

so changing, deleting, inserting or reordering any earlier entry breaks every
hash after it. When a secret key is supplied each entry also carries an
HMAC-SHA-256 tag, which stops someone who can rewrite the file from simply
recomputing the whole chain. The latest hash (the "head") can be copied to a
place outside the system (an email to the auditor, a printed sign-off, another
database) to prove later that the ledger existed in that state.

Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    """Deterministic JSON: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(record: Mapping[str, Any], salt: str = "") -> str:
    """Hash a record (for example an applicant's input features) so that the ledger
    can prove *which* inputs a decision used without storing personal data."""
    return sha256_hex(salt.encode("utf-8") + canonical(record))


@dataclass(frozen=True)
class Entry:
    index: int
    timestamp: str
    actor: str
    event: str
    payload: Dict[str, Any]
    prev_hash: str
    hash: str
    mac: Optional[str] = None

    def body(self) -> Dict[str, Any]:
        return {"index": self.index, "timestamp": self.timestamp, "actor": self.actor, "event": self.event,
                "payload": self.payload, "prev_hash": self.prev_hash}

    def to_dict(self) -> Dict[str, Any]:
        d = {**self.body(), "hash": self.hash}
        if self.mac is not None:
            d["mac"] = self.mac
        return d

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "Entry":
        return Entry(int(d["index"]), str(d["timestamp"]), str(d["actor"]), str(d["event"]), dict(d["payload"]),
                     str(d["prev_hash"]), str(d["hash"]), d.get("mac"))


@dataclass(frozen=True)
class Verification:
    ok: bool
    entries: int
    head: str
    first_bad_index: Optional[int] = None
    problem: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


class TamperError(Exception):
    """Raised when appending to a ledger whose existing content fails verification."""


class Ledger:
    """A JSONL file of chained entries.

    Parameters
    ----------
    path: ledger file; created on first append.
    key: optional secret (bytes or str) for per-entry HMAC tags.
    clock: callable returning an ISO-8601 UTC timestamp (injectable for tests).
    """

    def __init__(self, path: str, key: Optional[bytes | str] = None, clock: Optional[Callable[[], str]] = None) -> None:
        self.path = str(path)
        self.key = key.encode("utf-8") if isinstance(key, str) else key
        self._clock = clock or (lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds"))

    # ------------------------------------------------------------------ reading
    def __iter__(self) -> Iterator[Entry]:
        if not os.path.exists(self.path):
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield Entry.from_dict(json.loads(line))

    def entries(self) -> List[Entry]:
        return list(self)

    def head(self) -> str:
        """Hash of the last entry (GENESIS for an empty ledger)."""
        last = GENESIS
        for e in self:
            last = e.hash
        return last

    # ------------------------------------------------------------------ writing
    def _mac(self, entry_hash: str) -> Optional[str]:
        if self.key is None:
            return None
        return hmac.new(self.key, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()

    def append(self, event: str, payload: Mapping[str, Any], actor: str = "system") -> Entry:
        """Verify the existing chain, then append one entry and flush it to disk."""
        check = self.verify()
        if not check.ok:
            raise TamperError(f"refusing to append: entry {check.first_bad_index}: {check.problem}")
        body = {"index": check.entries, "timestamp": self._clock(), "actor": actor, "event": event,
                "payload": json.loads(canonical(dict(payload))), "prev_hash": check.head}
        h = sha256_hex(canonical(body))
        entry = Entry(hash=h, mac=self._mac(h), **body)
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return entry

    def record_decision(
        self,
        model_id: str,
        model_version: str,
        inputs: Mapping[str, Any],
        score: float,
        decision: str,
        reasons: Optional[List[str]] = None,
        subject_ref: str = "",
        actor: str = "model",
        salt: str = "",
    ) -> Entry:
        """Log an automated decision. Inputs are stored as a fingerprint, not in the clear."""
        return self.append(
            "decision",
            {"model_id": model_id, "model_version": model_version, "subject_ref": subject_ref,
             "input_fingerprint": fingerprint(inputs, salt), "score": float(score), "decision": decision,
             "reasons": list(reasons or [])},
            actor=actor,
        )

    def record_override(self, decision_index: int, new_decision: str, justification: str, actor: str) -> Entry:
        """Log a human override of an earlier decision entry, linked by index and hash."""
        target = next((e for e in self if e.index == decision_index), None)
        if target is None or target.event != "decision":
            raise ValueError(f"entry {decision_index} is not a decision")
        if not justification.strip():
            raise ValueError("an override needs a justification")
        return self.append(
            "override",
            {"decision_index": decision_index, "decision_hash": target.hash,
             "previous_decision": target.payload.get("decision"), "new_decision": new_decision,
             "justification": justification},
            actor=actor,
        )

    # ------------------------------------------------------------------ verification
    def verify(self, expected_head: Optional[str] = None) -> Verification:
        """Recompute the chain. ``expected_head`` is a head hash saved earlier outside the system."""
        prev, n = GENESIS, 0
        seen_expected = expected_head is None or expected_head == GENESIS
        if not os.path.exists(self.path):
            return Verification(seen_expected, 0, GENESIS, None, None if seen_expected else "anchored head not found")
        with open(self.path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh):
                line = line.strip()
                if not line:
                    continue
                try:
                    e = Entry.from_dict(json.loads(line))
                except (ValueError, KeyError, TypeError) as exc:
                    return Verification(False, n, prev, n, f"unreadable entry on line {lineno + 1}: {exc}")
                if e.index != n:
                    return Verification(False, n, prev, n, f"index {e.index} where {n} was expected (entry removed, inserted or reordered)")
                if e.prev_hash != prev:
                    return Verification(False, n, prev, n, "prev_hash does not match the previous entry")
                if sha256_hex(canonical(e.body())) != e.hash:
                    return Verification(False, n, prev, n, "content does not match its hash (entry was altered)")
                if self.key is not None:
                    if e.mac is None or not hmac.compare_digest(e.mac, self._mac(e.hash) or ""):
                        return Verification(False, n, prev, n, "missing or invalid HMAC tag")
                prev, n = e.hash, n + 1
                if expected_head is not None and e.hash == expected_head:
                    seen_expected = True
        if not seen_expected:
            return Verification(False, n, prev, None, "anchored head not found: history before the anchor was rewritten or truncated")
        return Verification(True, n, prev)
