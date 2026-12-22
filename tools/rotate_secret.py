"""Replace SECRET_KEY in .env with a fresh random 256-bit key.

  python tools/rotate_secret.py            # edits ./.env (creates it if missing)
  python tools/rotate_secret.py --file /path/to/.env

The new key is never printed. Rotating the key signs everybody out and invalidates every
outstanding confirmation / newsletter link - that is exactly what you want after a leak.
Restart the app afterwards. This script does not touch git; run tools/scan_repo.py next.
"""
import argparse
import os
import re
import secrets
import stat
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default=".env")
    args = ap.parse_args()

    key = secrets.token_hex(32)
    lines = []
    if os.path.exists(args.file):
        with open(args.file, encoding="utf-8") as fh:
            lines = fh.read().splitlines()

    replaced = False
    for i, line in enumerate(lines):
        if re.match(r"^\s*SECRET_KEY\s*=", line):
            lines[i] = f"SECRET_KEY={key}"
            replaced = True
    if not replaced:
        lines.append(f"SECRET_KEY={key}")

    with open(args.file, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    try:
        os.chmod(args.file, stat.S_IRUSR | stat.S_IWUSR)  # 0600 where the OS supports it
    except OSError:
        pass

    print(f"New SECRET_KEY written to {args.file} ({len(key)} characters, not shown).")
    print("Next steps:")
    print("  1. Restart the application (all old sessions and email links are now invalid).")
    print("  2. python tools/scan_repo.py   # make sure no .env / database is tracked by git")
    print("  3. Never commit .env. The OLD key must be treated as public forever.")


if __name__ == "__main__":
    sys.exit(main())
