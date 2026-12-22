from __future__ import annotations

import argparse
import csv
import json
import sys

from . import __version__, check

TIPS = {
    "aid": "BISP writes only from 8171 and never wants money. Check at 8171.bisp.gov.pk.",
    "prize": "A real prize has no fee. Do not call the number.",
    "bank": "Open your bank or wallet app yourself, or call the number on the back of the card.",
    "otp": "Never share a code. Whoever has it can empty your account.",
    "default": "Do not reply, click or pay. You can report the number to PTA by SMS to 9000.",
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pk-scam-sms-detector", description="Check SMS messages for scams common in Pakistan.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check one message ('-' reads stdin)")
    c.add_argument("text")
    c.add_argument("--sender", default="", help="number or name the SMS came from")
    c.add_argument("--json", action="store_true")
    f = sub.add_parser("file", help="check a CSV or TSV file and write the result columns next to it")
    f.add_argument("path")
    f.add_argument("-o", "--output", help="default is stdout")
    f.add_argument("--text-column", default="text")
    f.add_argument("--sender-column", default="sender")
    s = sub.add_parser("serve", help="run the HTTP API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            r = check(sys.stdin.read() if a.text == "-" else a.text, a.sender)
            if a.json:
                print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(f"{r.label.upper()}  {r.score:.0%}" + (f"  (looks like: {r.kind})" if r.kind else ""))
                for x in r.reasons:
                    print(f"  - {x['text']}")
                if r.label != "normal":
                    print(f"  Tip: {TIPS.get(r.kind, TIPS['default'])}")
            return int(r.label == "scam")
        if a.cmd == "file":
            with open(a.path, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh, delimiter="\t" if a.path.endswith(".tsv") else ","))
            if not rows or a.text_column not in rows[0]:
                raise ValueError(f"{a.path}: no rows or no column '{a.text_column}' (see --text-column)")
            out = open(a.output, "w", encoding="utf-8", newline="") if a.output else sys.stdout
            w = csv.DictWriter(out, [*rows[0], "scam_label", "scam_score", "scam_kind", "scam_reasons"], lineterminator="\n")
            w.writeheader()
            n = 0
            for row in rows:
                if (row[a.text_column] or "").strip():
                    r = check(row[a.text_column], row.get(a.sender_column) or "")
                    n += r.label == "scam"
                    row.update(scam_label=r.label, scam_score=r.score, scam_kind=r.kind, scam_reasons=";".join(x["rule"] for x in r.reasons))
                w.writerow(row)
            if a.output:
                out.close()
            print(f"{n} of {len(rows)} messages look like scams", file=sys.stderr)
            return 0
        from .server import make_server
        srv = make_server(a.host, a.port)
        print(f"listening on http://{a.host}:{srv.server_port}/check")
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0
