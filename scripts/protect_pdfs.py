#!/usr/bin/env python3
"""Password-protect every PDF in data/ except the public CV.

    python3 scripts/protect_pdfs.py         # encrypt any new, unprotected PDFs
    python3 scripts/protect_pdfs.py --all   # re-encrypt everything (after a password change)

Drop a normal PDF into data/ and run this before committing. The readable
original moves to private/ (gitignored) and data/ keeps an AES-256 copy.
The password lives in private/password.txt. Requires mutool (mupdf-tools).
"""
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
PRIVATE = ROOT / "private"
PASSWORD_FILE = PRIVATE / "password.txt"
PUBLIC = {"atgaocv.pdf"}


def opens(pdf, password=None):
    """True if the PDF can be opened with the given password (or with none)."""
    auth = ["-p", password] if password else []
    result = subprocess.run(["mutool", "info", *auth, str(pdf)], capture_output=True)
    return result.returncode == 0


def get_password():
    if not PASSWORD_FILE.exists():
        PASSWORD_FILE.write_text("-".join(secrets.token_hex(2) for _ in range(5)) + "\n")
        PASSWORD_FILE.chmod(0o600)
        print(f"Generated a password in {PASSWORD_FILE.relative_to(ROOT)}")
    password = PASSWORD_FILE.read_text().strip()
    if not password:
        sys.exit(f"{PASSWORD_FILE} is empty")
    return password


def encrypt(source, target, password):
    with tempfile.TemporaryDirectory(dir=PRIVATE) as tmp:
        out = Path(tmp) / "encrypted.pdf"
        subprocess.run(
            ["mutool", "clean", "-E", "aes-256", "-U", password, "-O", password, str(source), str(out)],
            check=True,
        )
        if opens(out) or not opens(out, password):
            sys.exit(f"Encryption check failed for {source.name}; data/ was not changed")
        if source != PRIVATE / source.name:
            shutil.copy2(source, PRIVATE / source.name)
        shutil.copyfile(out, target)
    print(f"Protected data/{target.name}")


def main():
    if not shutil.which("mutool"):
        sys.exit("mutool not found (try: sudo apt install mupdf-tools)")
    PRIVATE.mkdir(exist_ok=True)
    password = get_password()
    for pdf in sorted(p for p in DATA.iterdir() if p.suffix.lower() == ".pdf"):
        if pdf.name in PUBLIC:
            continue
        if opens(pdf):
            encrypt(pdf, pdf, password)
        elif "--all" in sys.argv[1:]:
            original = PRIVATE / pdf.name
            if original.exists():
                encrypt(original, pdf, password)
            else:
                print(f"Skipped data/{pdf.name}: no original in private/")
        else:
            print(f"Already protected: data/{pdf.name}")


if __name__ == "__main__":
    main()
