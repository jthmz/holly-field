"""Report provenance — integrity manifest, SBOM, and optional signing.

Chain-of-custody for an engagement's deliverables, with no third-party
dependencies:

* a **manifest** recording what produced the report (Holly version, the exact
  versions of every external tool detected at run time, the signature-catalog
  hash) and a SHA-256 of each report artifact, so a recipient can verify the
  files are intact and know precisely how they were generated;
* a **CycloneDX SBOM** of the components involved;
* an optional **detached signature** over the manifest, produced with ``openssl``
  when the operator supplies a private key.

The manifest hashes alone give tamper-evidence; the signature adds authenticity
when a key is available.
"""
from __future__ import annotations

import hashlib
import json
import platform
import uuid
from pathlib import Path

from . import tools
from .model import Run
from .version import AUTHOR, PRODUCT, VERSION

_CATALOG = Path(__file__).with_name("signatures") / "risk.json"


def tool_versions() -> dict[str, str]:
    """name -> version for every external tool detected as present."""
    out: dict[str, str] = {}
    for name, info in tools.detect().items():
        if info.present:
            out[name] = info.version or "unknown"
    return out


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _catalog_fingerprint() -> dict[str, str]:
    try:
        raw = _CATALOG.read_bytes()
    except OSError:
        return {"name": _CATALOG.name, "sha256": ""}
    fp = {"name": _CATALOG.name, "sha256": hashlib.sha256(raw).hexdigest()}
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and "version" in data:
            fp["version"] = str(data["version"])
    except ValueError:
        pass
    return fp


def build_manifest(run: Run, report_paths: dict[str, Path]) -> dict:
    scope = run.scope
    artifacts = []
    for kind, path in sorted(report_paths.items()):
        p = Path(path)
        if p.exists():
            artifacts.append({
                "kind": kind, "file": p.name, "bytes": p.stat().st_size,
                "sha256": _sha256_file(p),
            })
    return {
        "schema": "holly-field.provenance/1",
        "product": PRODUCT,
        "producer_version": VERSION,
        "run_id": run.run_id,
        "operator": scope.operator,
        "authorization_reference": scope.reference,
        "scope": [str(n) for n in scope.networks],
        "started": run.started,
        "finished": run.finished,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "external_tools": tool_versions(),
        "signature_catalog": _catalog_fingerprint(),
        "artifacts": artifacts,
    }


def build_sbom(run: Run) -> dict:
    """A minimal, valid CycloneDX 1.5 SBOM of the components in play."""
    components = [
        {"type": "application", "name": "python", "version": platform.python_version(),
         "scope": "required"},
        {"type": "data", "name": _CATALOG.name,
         "version": _catalog_fingerprint().get("version", "bundled"),
         "scope": "required"},
    ]
    for name, version in sorted(tool_versions().items()):
        components.append({
            "type": "application", "name": name, "version": version,
            "scope": "optional",
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": run.finished or run.started,
            "tools": [{"vendor": AUTHOR, "name": PRODUCT, "version": VERSION}],
            "component": {"type": "application", "name": PRODUCT, "version": VERSION},
        },
        "components": components,
    }


def write_provenance(run: Run, out_dir: Path, stem: str,
                     report_paths: dict[str, Path],
                     sign_key: str | Path | None = None) -> dict[str, Path]:
    """Write manifest.json and sbom.json (+ optional signature); return paths."""
    out_dir = Path(out_dir)
    paths: dict[str, Path] = {}

    manifest = build_manifest(run, report_paths)
    manifest_path = out_dir / f"{stem}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    paths["manifest"] = manifest_path

    sbom_path = out_dir / f"{stem}.sbom.json"
    sbom_path.write_text(json.dumps(build_sbom(run), indent=2), encoding="utf-8")
    paths["sbom"] = sbom_path

    if sign_key:
        signed = sign_manifest(manifest_path, sign_key)
        if signed is not None:
            sig, method = signed
            paths["signature"] = sig
            run.note(f"Report manifest signed ({method}) → {sig.name}")
        else:
            run.note("Report manifest NOT signed (openssl missing, bad key, or signing failed); "
                     "manifest SHA-256 hashes still provide tamper-evidence.")

    for p in paths.values():
        try:
            p.chmod(0o600)
        except OSError:
            pass
    return paths


def sign_manifest(manifest_path: Path, key_path: str | Path) -> tuple[Path, str] | None:
    """Detached ``openssl`` signature over the manifest.

    Returns ``(sig_path, method)`` or ``None``. Tries the ``dgst -sha256 -sign``
    interface first (RSA / ECDSA keys), then falls back to ``pkeyutl -rawin``
    (Ed25519 / Ed448, which the dgst interface cannot sign). ``method`` tells a
    verifier which ``openssl`` verb reproduces the check.
    """
    if not tools.have("openssl"):
        return None
    key = Path(key_path)
    if not key.exists():
        return None
    sig_path = Path(str(manifest_path) + ".sig")
    attempts = (
        ("dgst-sha256",
         ("dgst", "-sha256", "-sign", str(key), "-out", str(sig_path), str(manifest_path))),
        ("pkeyutl-rawin",
         ("pkeyutl", "-sign", "-rawin", "-inkey", str(key),
          "-in", str(manifest_path), "-out", str(sig_path))),
    )
    for method, args in attempts:
        res = tools.run("openssl", *args, timeout=20)
        if res and res[0] == 0 and sig_path.exists() and sig_path.stat().st_size > 0:
            return sig_path, method
        # Clean up a failed/empty signature so it is never mistaken for a real one.
        try:
            sig_path.unlink()
        except OSError:
            pass
    return None
