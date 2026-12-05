#!/usr/bin/env python3
"""Generate local secrets for Docker Compose (./secrets/*.txt) or print them as env lines.

Usage:
    python scripts/generate_secrets.py          # writes ./secrets/*.txt (never overwrites existing files)
    python scripts/generate_secrets.py --env    # prints CTFTE_* lines for a local .env file
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import stat
from pathlib import Path

SECRETS_DIR = Path(__file__).resolve().parent.parent / "secrets"


def generate() -> dict[str, str]:
    return {
        "ctfte_db_password": secrets.token_urlsafe(32),
        "ctfte_api_key_pepper": secrets.token_urlsafe(48),
        "ctfte_bootstrap_admin_key": "ctfte_boot_" + secrets.token_urlsafe(40),
        # 32 random bytes = Ed25519 private key seed
        "ctfte_evidence_signing_key_b64": base64.b64encode(os.urandom(32)).decode(),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", action="store_true", help="print CTFTE_* variables instead of writing files")
    args = parser.parse_args()
    values = generate()
    if args.env:
        # The database password is intentionally omitted: setting it switches the app from SQLite to PostgreSQL.
        for name, value in values.items():
            if name != "ctfte_db_password":
                print(f"{name.upper()}={value}")
        return
    SECRETS_DIR.mkdir(exist_ok=True)
    for name, value in values.items():
        path = SECRETS_DIR / f"{name}.txt"
        if path.exists():
            print(f"skip (exists): {path}")
            continue
        path.write_text(value)
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        print(f"created: {path}")
    print("\nThe bootstrap admin key is in secrets/ctfte_bootstrap_admin_key.txt - use it as X-API-Key.")


if __name__ == "__main__":
    main()
