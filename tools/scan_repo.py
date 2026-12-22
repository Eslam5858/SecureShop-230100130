"""Read-only git hygiene check. Changes nothing.

  python tools/scan_repo.py [path-to-repo]

Looks for: tracked .env / database files, secrets that were ever committed (history),
and credentials written in tracked docs. Exit code 1 when something is found.
Findings are masked: values are never printed in full.
"""
import fnmatch
import re
import subprocess
import sys

SENSITIVE_PATHS = [".env", ".env.*", "*.db", "*.sqlite", "*.sqlite3", "instance/*", "*.pem", "*.key"]
ALLOWED = {".env.example"}

SECRET_PATTERNS = [
    ("SECRET_KEY value", re.compile(r"SECRET_KEY\s*=\s*['\"]?([^\s'\"#]{6,})")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("MAIL/DB password", re.compile(r"(?:MAIL_PASSWORD|DB_PASSWORD|DATABASE_URL)\s*=\s*['\"]?([^\s'\"#]{6,})")),
]
PLACEHOLDERS = re.compile(r"(?i)^(put-a-long|change-me|your-|xxxx|<|\$\{|os\.|config\[|environ)")
DOC_PASSWORD = re.compile(
    r"(?i)(?:password|pass|pwd)\W{0,4}\s*\|?\s*([A-Za-z0-9!@#$%^&*_\-]{8,})\b"
    r"|(?:make_admin|setup_user)\.py\s+\S+\s+([^\s-][^\s]{7,})"
)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, *args], capture_output=True, text=True, errors="replace"
    )


def mask(v):
    return v[:2] + "*" * max(len(v) - 2, 4) + f" ({len(v)} chars)"


def is_sensitive(path):
    base = path.split("/")[-1]
    if base in ALLOWED:
        return False
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(base, p) for p in SENSITIVE_PATHS)


def main():
    repo = sys.argv[1] if len(sys.argv) > 1 else "."
    if git(repo, "rev-parse", "--git-dir").returncode != 0:
        print("Not a git repository.")
        return 2

    problems = []

    # 1) files tracked right now
    tracked = git(repo, "ls-files").stdout.splitlines()
    for path in tracked:
        if is_sensitive(path):
            problems.append(("TRACKED NOW", path, "being in .gitignore does not untrack it: git rm --cached"))

    # 2) sensitive files that ever existed in any commit
    ever = set(
        git(repo, "log", "--all", "--name-only", "--format=").stdout.splitlines()
    )
    for path in sorted(p for p in ever if p and is_sensitive(p)):
        problems.append(("IN HISTORY", path, "present in old commits: rewrite history"))

    # 3) secret-looking values anywhere in history (added lines only)
    log = git(repo, "log", "--all", "-p", "--no-color", "--format=commit %h").stdout
    commit, seen = "?", set()
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for label, rx in SECRET_PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            value = m.group(1) if m.groups() else m.group(0)
            if PLACEHOLDERS.match(value):
                continue
            tag = (label, value)
            if tag not in seen:
                seen.add(tag)
                problems.append(("SECRET IN HISTORY", f"{label} @ {commit}", mask(value)))

    # 4) credentials written into tracked docs
    for path in tracked:
        if not path.lower().endswith((".md", ".txt", ".rst")):
            continue
        text = git(repo, "show", f"HEAD:{path}").stdout
        for n, line in enumerate(text.splitlines(), 1):
            m = DOC_PASSWORD.search(line)
            if m:
                value = next(g for g in m.groups() if g)
                if any(c.isdigit() for c in value) and not PLACEHOLDERS.match(value):
                    problems.append(("PASSWORD IN DOCS?", f"{path}:{n}", mask(value)))

    # 5) .gitignore sanity
    ignore = git(repo, "show", "HEAD:.gitignore").stdout
    for needed in (".env", "*.db"):
        if needed not in ignore.split():
            problems.append(("GITIGNORE", ".gitignore", f"missing entry: {needed}"))

    if not problems:
        print("OK: nothing sensitive found in the working tree or history.")
        return 0

    width = max(len(p[0]) for p in problems)
    print("Findings:\n")
    for kind, where, note in problems:
        print(f"  {kind:<{width}}  {where}  -  {note}")

    print(
        """
How to fix (do these in order, on a fresh clone/backup first):
  1. Rotate every secret listed above (python tools/rotate_secret.py; change passwords).
     Cleaning history does NOT un-leak a secret: anything pushed or shared must be
     considered public. Rotation is the real fix, cleaning is hygiene.
  2. git rm --cached .env instance/secureshop.db        (stop tracking, keep the local file)
  3. git filter-repo --invert-paths --path .env --path instance/secureshop.db
       (pip install git-filter-repo; it removes the files from ALL commits)
  4. git push --force --all   and ask collaborators to re-clone. Delete old forks/zips you shared.
  5. Re-run this script until it prints OK."""
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
