import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from security_vault.core import append_event, read_events, verify_events, export_redacted

class VaultTests(unittest.TestCase):
    def test_chain_and_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"log.jsonl"
            append_event(p,"Synthetic note","fake/item",hashlib.sha256(b"fixture").hexdigest())
            append_event(p,"Second synthetic note")
            events=read_events(p); self.assertTrue(verify_events(events)[0])
            events[0]["note"]="tampered"; self.assertFalse(verify_events(events)[0])
    def test_invalid_hash_and_redacted_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"log"
            with self.assertRaises(ValueError): append_event(p,"note",evidence_hash="bad")
            append_event(p,"Synthetic","/private/path", "a"*64)
            out=Path(d)/"report.md"; export_redacted(read_events(p),out)
            text=out.read_text(); self.assertNotIn("/private/path",text); self.assertNotIn("a"*64,text); self.assertIn("[redacted]",text)
    def test_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"events"; append_event(p,"note")
            self.assertEqual(p.stat().st_mode & 0o777,0o600)

if __name__=="__main__": unittest.main()
