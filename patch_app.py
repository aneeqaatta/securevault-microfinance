"""One-time edit of app.py: puts the hardening hook at the end of the file.

You do not need to find any line yourself. The script
  1. saves a backup copy as app.py.bak,
  2. removes the old start-up block (if there is one),
  3. adds the new ending,
  4. checks that the result is valid Python, and restores the backup if it is not.
It is safe to run twice.

Usage (in the project folder):  python patch_app.py
"""
import re
from pathlib import Path

path = Path(__file__).resolve().parent / "app.py"
text = path.read_text(encoding="utf-8")

NEW_ENDING = '''# Security headers and no-cache rules for every response (see hardening.py).
from hardening import apply_hardening  # noqa: E402

apply_hardening(app)


if __name__ == "__main__":
    raise SystemExit("Start the site with:  python run.py")
'''

if "apply_hardening(app)" in text:
    print("app.py already has the hardening hook. Nothing to do.")
    raise SystemExit(0)

backup = path.with_name("app.py.bak")
backup.write_text(text, encoding="utf-8")

match = re.search(r"^if __name__ == ['\"]__main__['\"]\s*:", text, re.MULTILINE)
if match:
    kept = text[:match.start()]
    print("Found the old start-up block and removed it.")
else:
    kept = text
    print("No old start-up block found. Adding the new ending to the end of the file.")

new_text = kept.rstrip() + "\n\n\n" + NEW_ENDING

try:
    compile(new_text, "app.py", "exec")
except SyntaxError as error:
    print(f"\nSTOPPED: app.py has a problem on line {error.lineno}: {error.msg}")
    print("Your file was NOT changed (the backup is app.py.bak).")
    print("Look at that line: it is probably cut off or mistyped. Send me the line.")
    raise SystemExit(1)

path.write_text(new_text, encoding="utf-8")
print("Done. Backup saved as app.py.bak. Now start the site with:  python run.py")