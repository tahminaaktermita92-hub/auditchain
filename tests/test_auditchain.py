import json
import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from auditchain import GENESIS, Ledger, TamperError, Txn, canonical, fingerprint, log_reconciliation, reconcile  # noqa: E402
from auditchain.cli import main  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ledger.jsonl")
        ticks = iter(f"2026-01-01T00:00:{i:02d}.000+00:00" for i in range(60))
        self.clock = lambda: next(ticks)

    def tearDown(self):
        self.tmp.cleanup()

    def ledger(self, key=None):
        return Ledger(self.path, key=key, clock=self.clock)

    def lines(self):
        return open(self.path, encoding="utf-8").read().splitlines()

    def write(self, lines):
        open(self.path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")


class Chain(Base):
    def test_empty_ledger(self):
        v = self.ledger().verify()
        self.assertTrue(v.ok)
        self.assertEqual((v.entries, v.head), (0, GENESIS))

    def test_append_links_entries(self):
        led = self.ledger()
        a = led.append("x", {"n": 1})
        b = led.append("x", {"n": 2})
        self.assertEqual(a.prev_hash, GENESIS)
        self.assertEqual(b.prev_hash, a.hash)
        self.assertEqual(led.head(), b.hash)
        self.assertEqual(led.verify().entries, 2)

    def test_hash_is_reproducible(self):
        a = self.ledger().append("x", {"b": 1, "a": "é"})
        import hashlib
        self.assertEqual(a.hash, hashlib.sha256(canonical(a.body())).hexdigest())
        self.assertEqual(canonical({"b": 1, "a": 2}), b'{"a":2,"b":1}')

    def test_edit_is_detected(self):
        led = self.ledger()
        for i in range(4):
            led.append("x", {"amount": i})
        ls = self.lines()
        ls[1] = ls[1].replace('"amount": 1', '"amount": 100')
        self.write(ls)
        v = led.verify()
        self.assertFalse(v.ok)
        self.assertEqual(v.first_bad_index, 1)
        with self.assertRaises(TamperError):
            led.append("x", {})

    def test_delete_insert_reorder_detected(self):
        led = self.ledger()
        for i in range(4):
            led.append("x", {"n": i})
        orig = self.lines()
        self.write(orig[:1] + orig[2:])
        self.assertEqual(led.verify().first_bad_index, 1)
        self.write([orig[1], orig[0]] + orig[2:])
        self.assertEqual(led.verify().first_bad_index, 0)
        self.write(orig[:2] + [orig[1]] + orig[2:])
        self.assertFalse(led.verify().ok)
        self.write(orig)
        self.assertTrue(led.verify().ok)

    def test_truncation_needs_anchor(self):
        led = self.ledger()
        for i in range(3):
            led.append("x", {"n": i})
        anchored = led.head()
        self.write(self.lines()[:2])
        self.assertTrue(led.verify().ok)  # a shorter valid chain looks fine on its own...
        v = led.verify(expected_head=anchored)  # ...but not against the saved head
        self.assertFalse(v.ok)
        self.assertIn("anchored head", v.problem)

    def test_anchor_survives_growth(self):
        led = self.ledger()
        led.append("x", {})
        anchored = led.head()
        led.append("x", {})
        self.assertTrue(led.verify(expected_head=anchored).ok)

    def test_hmac_stops_full_rewrite(self):
        led = self.ledger(key="secret")
        led.append("x", {"n": 1})
        led.append("x", {"n": 2})
        self.assertTrue(led.verify().ok)
        # attacker without the key rebuilds a self-consistent chain
        forged = Ledger(self.path + ".forged", clock=self.clock)
        forged.append("x", {"n": 999})
        os.replace(self.path + ".forged", self.path)
        self.assertTrue(Ledger(self.path).verify().ok)  # hashes alone are consistent
        self.assertFalse(self.ledger(key="secret").verify().ok)  # tags are not
        self.assertFalse(Ledger(self.path, key="wrong").verify().ok)

    def test_garbage_line(self):
        led = self.ledger()
        led.append("x", {})
        self.write(self.lines() + ["not json"])
        v = led.verify()
        self.assertFalse(v.ok)
        self.assertEqual(v.first_bad_index, 1)


class Decisions(Base):
    def test_decision_stores_fingerprint_not_inputs(self):
        led = self.ledger()
        inputs = {"ssn": "123-45-6789", "income": 50000}
        e = led.record_decision("m", "1.0", inputs, 0.4, "declined", ["DTI"], subject_ref="A1")
        raw = open(self.path, encoding="utf-8").read()
        self.assertNotIn("123-45-6789", raw)
        self.assertEqual(e.payload["input_fingerprint"], fingerprint({"income": 50000, "ssn": "123-45-6789"}))
        self.assertNotEqual(fingerprint(inputs), fingerprint(inputs, salt="s"))

    def test_override_links_to_decision(self):
        led = self.ledger()
        d = led.record_decision("m", "1.0", {"a": 1}, 0.4, "declined")
        o = led.record_override(d.index, "approved", "manual review", actor="uw-1")
        self.assertEqual(o.payload["decision_hash"], d.hash)
        self.assertEqual(o.payload["previous_decision"], "declined")
        with self.assertRaises(ValueError):
            led.record_override(o.index, "approved", "x", actor="uw-1")
        with self.assertRaises(ValueError):
            led.record_override(d.index, "approved", "  ", actor="uw-1")


def T(i, d, amt, ref=""):
    return Txn(i, date.fromisoformat(d), amt, ref)


class Reconcile(Base):
    def test_three_pass_matching(self):
        book = [T("b1", "2026-03-01", 10000, "INV-1"), T("b2", "2026-03-02", 2500), T("b3", "2026-03-05", 2500),
                T("b4", "2026-03-10", 777), T("b5", "2026-03-11", 5000, "INV-9")]
        bank = [T("k1", "2026-03-03", 10000, "INV-1"), T("k2", "2026-03-06", 2500), T("k3", "2026-03-02", 2500),
                T("k4", "2026-03-20", 777), T("k5", "2026-03-12", 5050, "INV-9"), T("k6", "2026-03-15", 42)]
        r = reconcile(book, bank, date_tolerance_days=3)
        pairs = {(m.book_id, m.bank_id, m.rule) for m in r.matches}
        self.assertEqual(pairs, {("b1", "k1", "reference"), ("b2", "k3", "amount_date"), ("b3", "k2", "amount_date")})
        self.assertEqual([t.id for t in r.unmatched_book], ["b4"])  # 10 days apart: outside tolerance
        self.assertEqual([t.id for t in r.unmatched_bank], ["k4", "k6"])
        self.assertEqual(r.amount_mismatches[0]["difference_cents"], -50)
        self.assertFalse(r.balanced)
        self.assertEqual(r.summary()["matched"], 3)

    def test_balanced_and_duplicates(self):
        r = reconcile([T("b1", "2026-01-01", 100)], [T("k1", "2026-01-01", 100)])
        self.assertTrue(r.balanced)
        with self.assertRaises(ValueError):
            reconcile([T("b1", "2026-01-01", 1), T("b1", "2026-01-02", 2)], [])

    def test_parse_amounts_as_cents(self):
        self.assertEqual(Txn.parse({"id": "1", "date": "2026-01-01", "amount": "1,234.56"}).amount_cents, 123456)
        self.assertEqual(Txn.parse({"id": "1", "date": "2026-01-01", "amount": "0.29"}).amount_cents, 29)
        self.assertEqual(Txn.parse({"id": "1", "date": "2026-01-01", "amount": "-19.99"}).amount_cents, -1999)
        with self.assertRaises(ValueError):
            Txn.parse({"id": "1", "date": "2026-01-01", "amount": "abc"})

    def test_logged_to_ledger(self):
        led = self.ledger()
        book, bank = [T("b1", "2026-01-01", 100)], [T("k1", "2026-01-02", 100), T("k2", "2026-01-02", 5)]
        e = log_reconciliation(led, reconcile(book, bank), book, bank, period="2026-01")
        self.assertEqual(e.event, "reconciliation")
        self.assertEqual(e.payload["unmatched_bank"], ["k2"])
        self.assertEqual(len(e.payload["book_fingerprint"]), 64)
        self.assertTrue(led.verify().ok)


class Cli(Base):
    def test_cli_roundtrip(self):
        self.assertEqual(main(["append", self.path, "note", json.dumps({"k": "v"})]), 0)
        self.assertEqual(main(["verify", self.path]), 0)
        ls = self.lines()
        self.write([ls[0].replace('"v"', '"w"')])
        self.assertEqual(main(["verify", self.path]), 1)

    def test_cli_reconcile_and_demo(self):
        b, k = os.path.join(self.tmp.name, "b.csv"), os.path.join(self.tmp.name, "k.csv")
        open(b, "w").write("id,date,amount,reference\nb1,2026-01-01,10.00,R1\nb2,2026-01-02,5.00,\n")
        open(k, "w").write("id,date,amount,reference\nk1,2026-01-01,10.00,R1\n")
        self.assertEqual(main(["reconcile", self.path, b, k, "--period", "2026-01"]), 2)
        self.assertEqual(main(["verify", self.path]), 0)
        self.assertEqual(main(["demo", os.path.join(self.tmp.name, "demo.jsonl")]), 0)


if __name__ == "__main__":
    unittest.main()
