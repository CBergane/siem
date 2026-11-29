"""Fail the image build if an active CA path retains GHSA-6q48-6c7w-9gw2's anchor."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import ssl
import subprocess


BLOCKED_CERTIFICATE = "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
BLOCKED_PUBLIC_KEY = "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782"


def certificates(path):
    text = path.read_text(encoding="ascii")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if not blocks:
        raise ValueError(f"No certificates in {path}")
    for block in blocks:
        yield ssl.PEM_cert_to_DER_cert(block)


def fingerprints(der):
    public_pem = subprocess.run(["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"], input=der, capture_output=True, check=True).stdout
    public_der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public_pem, capture_output=True, check=True).stdout
    return hashlib.sha256(der).hexdigest(), hashlib.sha256(public_der).hexdigest()


def check_paths(paths):
    checked = {}
    results = []
    for path in paths:
        path = Path(path)
        files = [path] if not path.is_dir() else sorted(p for p in path.iterdir() if p.suffix in (".pem", ".crt") or re.fullmatch(r"[0-9a-fA-F]{8}\.\d+", p.name))
        count = 0
        for file in files:
            for der in certificates(file):
                digest = hashlib.sha256(der).hexdigest()
                if digest not in checked:
                    checked[digest] = fingerprints(der)
                certificate, public_key = checked[digest]
                if certificate == BLOCKED_CERTIFICATE or public_key == BLOCKED_PUBLIC_KEY:
                    raise ValueError(f"Found distrusted trust anchor in {file}")
                count += 1
        if not count:
            raise ValueError(f"No certificates in {path}")
        results.append({"path": str(path), "certificates": count})
    return results


def main():
    import pip._vendor.certifi as pip_certifi

    defaults = ssl.get_default_verify_paths()
    # Inspect the effective bundle AND hashed directory, including any stale links.
    paths = [defaults.cafile, defaults.capath, pip_certifi.where()]
    if not all(paths):
        raise ValueError("Missing effective Python/system trust paths")
    if importlib.util.find_spec("certifi"):
        import certifi
        paths.append(certifi.where())
    print(json.dumps({"ssl_paths": defaults._asdict(), "checked": check_paths(dict.fromkeys(paths))}, indent=2))


if __name__ == "__main__":
    main()
