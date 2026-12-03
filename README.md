# auditchain

A tamper-evident audit trail for automated decisions and financial reconciliation.

When a model declines a loan, prices a policy, or a reconciliation run clears a set of transactions, someone may later ask what exactly happened, with which model version, and whether the record was changed afterwards. An ordinary log file or database table cannot answer the last question.

`auditchain` is an append-only ledger in which every entry commits to the one before it with SHA-256. Editing, deleting, inserting or reordering any past entry breaks the chain, and `verify` reports the first entry that no longer checks out. It gives the audit-trail property people look to blockchains for, in a single local file with no network, no tokens and no dependencies beyond the Python standard library.

## Install

```
pip install .
```

Requires Python 3.9+. No third-party packages.

## Quick start

```
auditchain demo ledger.jsonl
```

```
3 entries written: {'ok': True, 'entries': 3, 'head': '6290347a…', ...}
after editing entry 0 on disk: {'ok': False, 'first_bad_index': 0, 'problem': 'content does not match its hash (entry was altered)'}
```

Command line:

```
auditchain append ledger.jsonl policy_change "{\"rule\": \"dti_max\", \"value\": 0.43}" --actor risk-team
auditchain verify ledger.jsonl
auditchain head ledger.jsonl
auditchain show ledger.jsonl --event decision --last 10
auditchain reconcile ledger.jsonl book.csv bank.csv --period 2026-03
```

`verify` exits with status 1 when the chain is broken.

## Use from Python

```python
from auditchain import Ledger

ledger = Ledger("decisions.jsonl", key=secret)       # key is optional

d = ledger.record_decision(
    model_id="credit-gbm", model_version="1.4.0",
    inputs=applicant_features,                        # stored as a fingerprint only
    score=0.37, decision="declined",
    reasons=["Income insufficient for amount of existing debt obligations"],
    subject_ref="APP-1001",
)
ledger.record_override(d.index, "approved", "Verified additional income", actor="underwriter-17")

ledger.verify()                  # Verification(ok=True, entries=2, head='…')
```

## What it protects against

| Change to the file | Detected by |
|---|---|
| Edit any field of a past entry | hash mismatch at that entry |
| Delete, insert or reorder entries | index / `prev_hash` mismatch |
| Rewrite the whole file with a new, self-consistent chain | HMAC tags, if a secret `key` is used |
| Truncate the newest entries | `verify(expected_head=…)` against a head hash saved elsewhere |

The last row matters: a shorter chain is still a valid chain. To detect truncation, periodically copy the output of `auditchain head` somewhere the writer of the ledger cannot change (an email to the auditor, a signed-off report, another system) and pass it back with `--expect-head`.

## Decisions without personal data

`record_decision` stores a SHA-256 fingerprint of the inputs, not the inputs themselves. The ledger can later prove that a decision used a particular set of inputs (re-hash the retained record and compare) without becoming another copy of customers' personal data. Pass a `salt` to prevent guessing of low-entropy inputs.

## Reconciliation

`reconcile` matches a book-side list against a bank-side list:

1. same unique reference, same amount → matched; same reference, different amount → reported as an amount mismatch;
2. same amount with the nearest date inside a tolerance (default 3 days);
3. everything else is a break.

Amounts are parsed to integer cents, so no match depends on floating-point rounding. `log_reconciliation` writes the summary, the breaks and fingerprints of both input files to the ledger, so the result of each period's run becomes part of the same tamper-evident trail. The CLI reads CSV files with the columns `id,date,amount,reference` (dates as `YYYY-MM-DD`) and exits with status 2 when there are breaks.

## Limits

- Tamper-evident, not tamper-proof: it shows that a record changed, it cannot stop someone with file access from changing it.
- One writer at a time. There is no locking for concurrent writers.
- Without a key and without an externally saved head, a person who can replace the whole file can replace it with a different valid chain.
- Fingerprints of low-entropy inputs can be guessed unless a salt is used.
- This is a research tool and has not been audited for production use.

## Tests

```
python -m unittest discover -s tests
```

## License

MIT
