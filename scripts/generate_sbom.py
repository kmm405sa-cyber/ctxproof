#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for CTXPROOF (stdlib only)."""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctxproof import __version__  # noqa: E402


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_sbom(*, artifact_dir: Path | None = None, deterministic_timestamp: str | None = None) -> dict[str, object]:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    opt_deps = project.get("optional-dependencies", {})
    signing_deps = opt_deps.get("signing", [])
    parser_deps = opt_deps.get("treesitter", opt_deps.get("parsers", []))
    token_deps = opt_deps.get("tokens", [])

    components: list[dict[str, object]] = []
    dependencies_list: list[dict[str, object]] = [
        {"ref": f"pkg:pypi/ctxproof@{__version__}", "dependsOn": []}
    ]

    extra_descriptions = {
        "signing": "Optional Ed25519 signing/verification backend enabled only via ctxproof[signing]. Core runtime has zero mandatory dependencies.",
        "treesitter": "Optional concrete syntax tree parsers enabled only via ctxproof[treesitter] or ctxproof[parsers].",
        "tokens": "Optional exact BPE tokenizer backend enabled only via ctxproof[tokens].",
    }
    seen_specs: set[tuple[str, str]] = set()
    for extra_name in ("signing", "treesitter", "parsers", "tokens"):
        for spec in opt_deps.get(extra_name, []):
            pkg_name = spec.split(">=")[0].split("==")[0].split("<")[0].strip()
            if (extra_name, pkg_name) in seen_specs:
                continue
            seen_specs.add((extra_name, pkg_name))
            components.append(
                {
                    "type": "library",
                    "bom-ref": f"pkg:pypi/{pkg_name}@{spec}",
                    "name": pkg_name,
                    "version": spec,
                    "scope": "optional",
                    "description": extra_descriptions.get(
                        extra_name,
                        f"Optional {extra_name} backend enabled only via ctxproof[{extra_name}].",
                    ),
                    "purl": f"pkg:pypi/{pkg_name}",
                }
            )

    if artifact_dir and artifact_dir.is_dir():
        for file in sorted(artifact_dir.iterdir()):
            if file.suffix in {".whl", ".gz"}:
                digest = _sha256_file(file)
                if digest:
                    components.append(
                        {
                            "type": "application",
                            "name": file.name,
                            "version": __version__,
                            "hashes": [{"alg": "SHA-256", "content": digest}],
                        }
                    )

    timestamp = deterministic_timestamp or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:ctxproof-{__version__}-sbom",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/ctxproof@{__version__}",
                "name": "ctxproof",
                "version": __version__,
                "description": project.get("description", ""),
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": f"pkg:pypi/ctxproof@{__version__}",
            },
            "properties": [
                {"name": "ctxproof:runtime_dependencies", "value": "0"},
                {"name": "ctxproof:optional_signing_extra", "value": ",".join(signing_deps)},
                {"name": "ctxproof:optional_parsers_extra", "value": ",".join(parser_deps)},
                {"name": "ctxproof:optional_tokens_extra", "value": ",".join(token_deps)},
            ],
        },
        "components": components,
        "dependencies": dependencies_list,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 JSON SBOM for ctxproof.")
    parser.add_argument("-o", "--output", default="dist/ctxproof.cdx.json", help="Output JSON path.")
    parser.add_argument("--dist-dir", default="dist", help="Optional artifact directory for distribution hashes.")
    parser.add_argument("--timestamp", default="2027-01-02T00:00:00Z", help="ISO UTC metadata timestamp.")
    args = parser.parse_args()

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    sbom = build_sbom(artifact_dir=Path(args.dist_dir), deterministic_timestamp=args.timestamp)
    out.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"ctxproof: wrote CycloneDX 1.5 SBOM to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
