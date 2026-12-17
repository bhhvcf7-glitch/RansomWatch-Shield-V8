"""Check exported ledger linkage and digests; authenticity is not guaranteed."""
import argparse
import json
from pathlib import Path
from .audit import verify
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    args=parser.parse_args()
    try:
        valid=verify(json.loads(args.report.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, KeyError):
        valid=False
    print("Ledger consistent" if valid else "Ledger invalid")
    raise SystemExit(0 if valid else 1)
if __name__=="__main__":
    main()
