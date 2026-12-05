"""Build the offline sprite from flag-icons v7.3.2. Pass its checkout directory."""
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def build(upstream):
    root = Path(__file__).resolve().parents[1]
    fixture = json.loads((root / "scripts/fixtures/iso_3166_1_alpha2.json").read_text())
    codes = sorted([*fixture["assigned_codes"], "XK", "XX"])
    sources = [(upstream / "flags/4x3" / f"{code.lower()}.svg").read_bytes() for code in codes]
    if hashlib.sha256(b"".join(sources)).hexdigest() != "47f62d672ed2e2e92f699f6469777ab139d8de90a45227ba8186d91570768c02":
        raise ValueError("Flag artwork differs from the reviewed v7.3.2 collection")

    ET.register_namespace("", "http://www.w3.org/2000/svg")
    ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")
    sprite = ET.Element("svg", viewBox="0 0 16640 12480", width="520", height="390")
    for code, source in zip(codes, sources):
        tile = ET.fromstring(source)
        # One column per second letter and one row per first letter, each tile 640 by 480.
        tile.attrib.update(x=str((ord(code[1]) - ord("A")) * 640),
                           y=str((ord(code[0]) - ord("A")) * 480), width="640", height="480")
        for element in tile.iter():
            element.attrib.pop("style", None)  # Upstream editor hints, unused by the flag paths.
        sprite.append(tile)
    output = root / "static/vendor/flag-icons/7.3.2/countries.svg"
    output.write_bytes(ET.tostring(sprite, encoding="utf-8") + b"\n")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
