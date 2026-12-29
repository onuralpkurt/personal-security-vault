"""Append-only JSONL notes with a verifiable SHA-256 link chain."""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ZERO = "0" * 64

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _digest(event):
    return hashlib.sha256(_canonical(event).encode("utf-8")).hexdigest()

def _secure_parent(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try: os.chmod(path.parent, 0o700)
    except OSError: pass

def append_event(log_path, note, evidence_ref=None, evidence_hash=None):
    """Append a metadata-only event. Evidence hash, when present, must be SHA-256."""
    path = Path(log_path).expanduser()
    if not isinstance(note, str) or not note.strip(): raise ValueError("note must be non-empty text")
    if evidence_hash is not None and (len(evidence_hash) != 64 or any(c not in "0123456789abcdefABCDEF" for c in evidence_hash)):
        raise ValueError("evidence_hash must be a 64-character hexadecimal SHA-256 digest")
    _secure_parent(path)
    existing = read_events(path) if path.exists() else []
    if path.exists():
        result = verify_events(existing)
        if not result[0]: raise ValueError("existing log failed verification: " + result[1])
    event = {"sequence": len(existing) + 1, "timestamp": datetime.now(timezone.utc).isoformat(), "note": note.strip(), "evidence_ref": evidence_ref, "evidence_sha256": evidence_hash.lower() if evidence_hash else None, "previous_hash": existing[-1]["record_hash"] if existing else ZERO}
    event["record_hash"] = _digest(event)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as stream:
            stream.write(_canonical(event) + "\n")
            stream.flush(); os.fsync(stream.fileno())
    except Exception:
        raise
    return event

def read_events(log_path):
    path = Path(log_path).expanduser()
    if not path.exists(): return []
    events = []
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip(): raise ValueError(f"blank line at record {number}")
            try: events.append(json.loads(line))
            except json.JSONDecodeError as exc: raise ValueError(f"invalid JSON at record {number}") from exc
    return events

def verify_events(events):
    previous = ZERO
    for expected, event in enumerate(events, 1):
        stored = event.get("record_hash")
        body = dict(event); body.pop("record_hash", None)
        if event.get("sequence") != expected: return False, f"record {expected}: sequence mismatch"
        if event.get("previous_hash") != previous: return False, f"record {expected}: previous hash mismatch"
        if stored != _digest(body): return False, f"record {expected}: record hash mismatch"
        previous = stored
    return True, f"verified {len(events)} record(s)"

def export_redacted(events, output_path):
    lines = ["# Incident notebook export", "", "Evidence references and hashes are redacted.", ""]
    for event in events:
        timestamp = event.get("timestamp", "unknown time")
        lines.extend([f"## Record {event.get('sequence', '?')} — {timestamp}", "", event.get("note", ""), "", "Evidence reference: [redacted]" if event.get("evidence_ref") else "Evidence reference: none", "Evidence hash: [redacted]" if event.get("evidence_sha256") else "Evidence hash: none", ""])
    dest=Path(output_path).expanduser(); _secure_parent(dest)
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as stream: stream.write("\n".join(lines))
    try: os.chmod(dest,0o600)
    except OSError: pass
