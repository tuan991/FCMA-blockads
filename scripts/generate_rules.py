#!/usr/bin/env python3
"""Generate all multi-client FCMA ad & tracker rule files from blocklist.txt.

Usage:
    python scripts/generate_rules.py          # regenerate all files in rules/
    python scripts/generate_rules.py --check  # exit non-zero if any file is out of sync
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLOCKLIST_PATH = ROOT / "blocklist.txt"
RULES_DIR = ROOT / "rules"
HOMEPAGE = "https://github.com/tuan991/FCMA-blockads"
DESC = (
    "Chặn tên miền quảng cáo và theo dõi (Ads & Trackers) "
    "thuần DNS/Rule — không MITM, không can thiệp ứng dụng."
)

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def parse_blocklist(path: Path) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if line.startswith("@@"):
            continue

        # Strip inline comment
        for marker in (" #", "\t#"):
            idx = line.find(marker)
            if idx != -1:
                line = line[:idx].strip()

        if line.startswith("||"):
            domain = line[2:].split("^", 1)[0].strip().lower().rstrip(".")
        else:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                domain = parts[1].strip().lower().rstrip(".")
            else:
                domain = parts[0].strip().lower().rstrip(".")

        if not DOMAIN_RE.match(domain):
            raise ValueError(f"Invalid domain on line {lineno} of {path.name}: {raw!r}")

        if domain not in seen:
            seen.add(domain)
            domains.append(domain)

    return domains


def render_files(domains: list[str]) -> dict[Path, str]:
    header_meta = [
        "#!name=FCMA Ad & Tracker Blocker",
        f"#!desc={DESC}",
        f"#!homepage={HOMEPAGE}",
        "#!category=AdBlock",
    ]

    ads_list = (
        "# FCMA Ad & Tracker Domain-Suffix Rule List\n"
        f"# Source: {HOMEPAGE}\n"
        f"# Total domains: {len(domains)}\n\n"
        + "\n".join(f"DOMAIN-SUFFIX,{d}" for d in domains)
        + "\n"
    )

    adguard = (
        "! Title: FCMA Ad & Tracker Blocklist\n"
        f"! Homepage: {HOMEPAGE}\n"
        f"! Total domains: {len(domains)}\n\n"
        + "\n".join(f"||{d}^" for d in domains)
        + "\n"
    )

    hosts = (
        "# FCMA Ad & Tracker Hosts List\n"
        f"# Source: {HOMEPAGE}\n"
        f"# Total domains: {len(domains)}\n\n"
        + "\n".join(f"0.0.0.0 {d}" for d in domains)
        + "\n"
    )

    reject_rules = "\n".join(f"DOMAIN-SUFFIX,{d},REJECT" for d in domains) + "\n"

    shadowrocket = "\n".join(header_meta) + "\n\n[Rule]\n" + reject_rules
    surge = "\n".join(header_meta) + "\n\n[Rule]\n" + reject_rules

    loon = (
        "#!name = FCMA Ad & Tracker Blocker\n"
        f"#!desc = {DESC}\n"
        f"#!homepage = {HOMEPAGE}\n"
        "#!tag = AdBlock\n\n"
        "[Rule]\n"
        + reject_rules
    )

    stash = (
        "name: FCMA Ad & Tracker Blocker\n"
        f"desc: {DESC}\n"
        "rules:\n"
        + "\n".join(f"  - DOMAIN-SUFFIX,{d},REJECT" for d in domains)
        + "\n"
    )

    egern = (
        "name: FCMA Ad & Tracker Blocker\n"
        f"description: {DESC}\n"
        "rules:\n"
        + "\n".join(
            f"  - domain_suffix:\n      match: {d}\n      policy: REJECT"
            for d in domains
        )
        + "\n"
    )

    qx = (
        "# FCMA Ad & Tracker Blocker (Quantumult X Filter)\n"
        f"# Source: {HOMEPAGE}\n"
        f"# Total domains: {len(domains)}\n\n"
        + "\n".join(f"host-suffix, {d}, reject" for d in domains)
        + "\n"
    )

    return {
        RULES_DIR / "FCMA_Ads.list": ads_list,
        RULES_DIR / "FCMA_AdGuard.txt": adguard,
        RULES_DIR / "FCMA_Hosts.txt": hosts,
        RULES_DIR / "FCMA_Ads_Shadowrocket.module": shadowrocket,
        RULES_DIR / "FCMA_Ads_Surge.sgmodule": surge,
        RULES_DIR / "FCMA_Ads_Loon.plugin": loon,
        RULES_DIR / "FCMA_Ads_Stash.stoverride": stash,
        RULES_DIR / "FCMA_Ads_Egern.yaml": egern,
        RULES_DIR / "FCMA_Ads_QuantumultX.snippet": qx,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate FCMA ad-block rule files.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated files match blocklist.txt without writing.",
    )
    args = parser.parse_args()

    domains = parse_blocklist(BLOCKLIST_PATH)
    rendered = render_files(domains)
    RULES_DIR.mkdir(parents=True, exist_ok=True)

    if args.check:
        mismatches: list[str] = []
        for path, expected in rendered.items():
            if not path.exists():
                mismatches.append(f"MISSING: {path.relative_to(ROOT)}")
                continue
            actual = path.read_text(encoding="utf-8").replace("\r\n", "\n")
            if actual != expected:
                mismatches.append(f"OUT OF SYNC: {path.relative_to(ROOT)}")
        if mismatches:
            for m in mismatches:
                print(m, file=sys.stderr)
            return 1
        print(f"OK: {len(rendered)} rule files in sync ({len(domains)} domains).")
        return 0

    for path, content in rendered.items():
        path.write_text(content, encoding="utf-8", newline="\n")

    print(f"Generated {len(rendered)} rule files from {len(domains)} unique domains.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
