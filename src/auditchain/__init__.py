"""auditchain: tamper-evident audit trail for automated decisions and financial reconciliation."""

from .ledger import GENESIS, Entry, Ledger, TamperError, Verification, canonical, fingerprint
from .reconcile import Match, Result, Txn, load_csv, log_reconciliation, reconcile

__all__ = [
    "GENESIS", "Entry", "Ledger", "TamperError", "Verification", "canonical", "fingerprint",
    "Match", "Result", "Txn", "load_csv", "log_reconciliation", "reconcile",
]
__version__ = "0.1.0"
