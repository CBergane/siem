"""Validate frozen CSS manifest coverage before sha256sum checks file contents."""

from pathlib import Path
import re


REQUIRED_PATHS = {
    "static/css/output.css",
    "static/css/public-auth.css",
    "static/css/public-landing.css",
    "static/css/production-compat.css",
}


def validate_manifest(path):
    paths = []
    for number, line in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        entry = re.fullmatch(r"[0-9a-fA-F]{64} [ *](.+)", line)
        if entry is None:
            raise ValueError(f"line {number}: expected a SHA-256 checksum and file path")
        paths.append(entry[1])
    if len(paths) != len(REQUIRED_PATHS) or set(paths) != REQUIRED_PATHS:
        raise ValueError("expected exactly the four required CSS paths, once each")


if __name__ == "__main__":
    try:
        validate_manifest(Path("scripts/reviewed-css.sha256"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"Invalid reviewed CSS manifest: {error}")
