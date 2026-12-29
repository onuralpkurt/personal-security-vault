import argparse
from .core import append_event, read_events, verify_events, export_redacted

def main():
    parser=argparse.ArgumentParser(prog="security-vault",description="Local incident notes and evidence hashes; no credentials.")
    parser.add_argument("--log",default="~/.personal-security-vault/events.jsonl",help="JSONL event log path")
    sub=parser.add_subparsers(dest="command",required=True)
    add=sub.add_parser("add"); add.add_argument("--note",required=True); add.add_argument("--evidence-ref"); add.add_argument("--evidence-hash")
    sub.add_parser("verify")
    exp=sub.add_parser("export"); exp.add_argument("--output",required=True)
    args=parser.parse_args()
    try:
        if args.command=="add":
            e=append_event(args.log,args.note,args.evidence_ref,args.evidence_hash); print(f"Added record {e['sequence']}: {e['record_hash']}")
        elif args.command=="verify":
            ok,msg=verify_events(read_events(args.log)); print(msg); raise SystemExit(0 if ok else 1)
        else:
            export_redacted(read_events(args.log),args.output); print(f"Wrote redacted report to {args.output}")
    except (ValueError,OSError) as exc: parser.error(str(exc))
