"""Build the self-contained field installer for the Holly Field console.

Produces ``dist/Holly-Field.run``: a POSIX self-extractor that drops the Holly
package (engine + web deck + signatures) into the operator's home, installs a
``holly`` launcher and a desktop entry, and needs no pip or network. Also
usable the ordinary way: ``pip install .`` exposes the same ``holly`` command.
"""
from __future__ import annotations

import base64
import hashlib
import io
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOP = "holly-field"

# Everything the installed tool needs to run, relative to the repo root.
INCLUDE_GLOBS = (
    "holly/*.py",
    "holly/web/*",
    "holly/signatures/*.json",
    "pyproject.toml",
    "README.md",
    "COMPARISONS.md",
)


def _members() -> list[Path]:
    out: list[Path] = []
    for pattern in INCLUDE_GLOBS:
        out.extend(sorted(ROOT.glob(pattern)))
    return [p for p in out if p.is_file()]


def make_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path in _members():
            rel = path.relative_to(ROOT)
            info = tar.gettarinfo(str(path), arcname=f"{TOP}/{rel.as_posix()}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with open(path, "rb") as fh:
                tar.addfile(info, fh)
    return buf.getvalue()


def installer(tgz_b64: str, digest: str) -> str:
    return f"""#!/bin/sh
# Holly Field 2.0 field installer. Self-contained; no pip or network needed.
set -eu
umask 077
if [ "$(id -u)" = 0 ]; then
  echo 'Install as your normal Linux account, not root.'; exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then echo 'python3 is required.'; exit 1; fi

DEST="${{HOME}}/.local/share/holly-field"
BIN="${{HOME}}/.local/bin"
APPS="${{HOME}}/.local/share/applications"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Verifying payload…"
cat <<'HOLLY_PAYLOAD' | base64 -d > "$TMP/holly.tgz"
{tgz_b64}
HOLLY_PAYLOAD
SUM="$(sha256sum "$TMP/holly.tgz" | cut -d' ' -f1)"
if [ "$SUM" != "{digest}" ]; then echo "Checksum mismatch; aborting."; exit 1; fi

echo "Installing to $DEST …"
tar -xzf "$TMP/holly.tgz" -C "$TMP"
mkdir -p "$DEST" "$BIN" "$APPS"
rm -rf "$DEST/holly" "$DEST/pyproject.toml"
cp -a "$TMP/{TOP}/." "$DEST/"

cat > "$BIN/holly" <<EOF
#!/bin/sh
export PYTHONPATH="$DEST\\${{PYTHONPATH:+:\\$PYTHONPATH}}"
exec /usr/bin/python3 -B -m holly.cli "\\$@"
EOF
chmod 0700 "$BIN/holly"

cat > "$APPS/holly-field.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Holly Field
Comment=Field reconnaissance & authorized network assessment console
Exec=$BIN/holly deck
Icon=$DEST/holly/web/mark.svg
Terminal=false
Categories=Network;Security;System;
EOF
chmod 0700 "$APPS/holly-field.desktop"

echo ""
echo "  Holly Field 2.0 installed."
echo ""
echo "  Launch the command deck (browser):   holly deck"
echo "  The full show (deck + terminals):    holly ignite -t auto -o \\"$(id -un)\\" -r ENGAGEMENT-1 --yes -m all"
echo "  Headless scan:                       holly scan -t 192.168.1.0/24 -o you -r REF --yes"
echo "  Detected tooling:                    holly tools"
echo ""
case ":${{PATH}}:" in
  *":$BIN:"*) : ;;
  *) echo "  Note: add $BIN to your PATH, e.g.:  export PATH=\\"$BIN:\\$PATH\\"" ; echo "" ;;
esac
"""


def build() -> tuple[bytes, str]:
    tgz = make_tarball()
    digest = hashlib.sha256(tgz).hexdigest()
    b64 = base64.b64encode(tgz).decode()
    # wrap base64 to a sane width for the heredoc
    wrapped = "\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))
    return tgz, installer(wrapped, digest)


def main() -> None:
    _tgz, script = build()
    out = ROOT / "dist" / "Holly-Field.run"
    out.parent.mkdir(exist_ok=True)
    out.write_text(script, encoding="utf-8")
    out.chmod(0o755)
    run_digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (ROOT / "dist" / "SHA256SUMS").write_text(
        f"{run_digest}  Holly-Field.run\n", encoding="utf-8")
    print(f"Built {out.name}: {out.stat().st_size:,} bytes")
    print(f"SHA256({out.name}) = {run_digest}")


if __name__ == "__main__":
    main()
