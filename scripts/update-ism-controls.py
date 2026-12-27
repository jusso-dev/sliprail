#!/usr/bin/env python3
"""Regenerate internal/compliance/ism_controls.json from ACSC's ISM OSCAL catalogue.

Download ISM_catalog.json for a tagged release from
https://github.com/AustralianCyberSecurityCentre/ism-oscal, then run:

    python3 -I scripts/update-ism-controls.py <ISM_catalog.json> [ISM-1234 ...]

Controls already in ism_controls.json are refreshed. Extra IDs are added. The script fails
if a cited control no longer exists, so a withdrawn control cannot linger in evidence packs.
"""
import json
import pathlib
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "internal/compliance/ism_controls.json"


def walk(node, found):
    for control in node.get("controls", []):
        found[control["id"].upper()] = control
        walk(control, found)
    for group in node.get("groups", []):
        walk(group, found)


def statement(control):
    parts = [p["prose"] for p in control.get("parts", []) if p.get("name") == "statement" and p.get("prose")]
    return "\n\n".join(parts).strip()


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    catalogue = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))["catalog"]
    current = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"controls": {}}
    wanted = sorted(set(current["controls"]) | {a.upper() for a in sys.argv[2:]})

    found = {}
    walk(catalogue, found)
    missing = [i for i in wanted if i not in found or not statement(found[i])]
    if missing:
        sys.exit(f"not in the catalogue: {', '.join(missing)}")

    version = catalogue["metadata"]["version"]
    OUT.write_text(
        json.dumps(
            {
                "source": f"https://github.com/AustralianCyberSecurityCentre/ism-oscal/releases/tag/v{version}",
                "version": version,
                "controls": {i: statement(found[i]) for i in wanted},
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"{OUT}: {len(wanted)} controls from ISM {version}")


if __name__ == "__main__":
    main()
