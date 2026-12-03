from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .model import ModelError, load
from .report import markdown
from .stride import analyze

log = logging.getLogger("tmac")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Generate a STRIDE threat model from a YAML system description.")
    p.add_argument("model", type=Path)
    p.add_argument("-o", "--output", type=Path, help="Markdown output file (default: stdout)")
    p.add_argument("--fail-on-high", action="store_true", help="exit 1 if any high-severity threat is found")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    try:
        m = load(args.model)
    except ModelError as exc:
        log.error("%s", exc)
        return 2
    threats = analyze(m)
    md = markdown(m, threats)
    if args.output:
        args.output.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 1 if args.fail_on_high and any(t.severity == "high" for t in threats) else 0


if __name__ == "__main__":
    raise SystemExit(main())
