# Container build trust

The `trusted-python` stage is shared by the frozen-asset verifier and final
application image. The old Node asset image is unnecessary for frozen packaging
and carried a separate compiled CA bundle. Tailwind inputs and staged comparison
commands remain unchanged; see [the frozen CSS policy](FROZEN_CSS_RELEASE.md).

The cached Python 3.12 base originally included pip 25.0.1 and Debian
`ca-certificates` 20250419. Both trusted the certificate/public key identified by
[GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2),
independently of the application's updated global certifi bundle.

## Bootstrap order

1. Verify the vendored, unmodified pip 26.3 wheel with `sha256sum` and install it
   with `--no-index --no-deps`. This step performs no network access and does not
   use the base pip's old CA bundle to fetch its replacement.
2. Update the official Debian package indexes and install `ca-certificates` with
   the existing OS dependencies. APT's signed Release/package authentication and
   Debian archive keyring remain enabled. No insecure repository or TLS options
   are used. Run the distribution's `update-ca-certificates --fresh`.
3. Check both the effective system bundle and hashed certificate directory, plus
   pip's vendored certifi. Fail before application requirements are downloaded if
   the affected certificate **or public key** remains trusted.
4. Install the unchanged application requirements, then repeat the guard including
   the global certifi bundle. Preserve the existing frozen CSS checksum gate.

On the verified Debian 13 base, the official update to
`20250419+deb13u1` removed the affected anchor. No explicit distrust override or
replacement of Debian's CA store was needed. Package version alone is insufficient:
`scripts/verify_build_trust.py` checks actual DER certificate and SPKI SHA-256
fingerprints, including stale hashed-directory links.

The guard addresses this advisory; it is not a complete certificate-policy audit.
Do not override `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`
or pip certificate options in deployment without separate trust review. Host and
container-engine trust are outside this image check.

## Artifact provenance and intentional updates

`scripts/bootstrap/` contains the official pip wheel, its checksum and a public
Sigstore bundle from PyPI's publish attestation. The wheel includes pip's MIT
license and vendored component license records. pip is a build tool, not an
application requirement.

- Release: [pip 26.3](https://pypi.org/project/pip/26.3/), Python >=3.10.
- [Official release notes](https://pip.pypa.io/en/stable/news/) identify vendored
  certifi 2026.10.23.
- Wheel: `pip-26.3-py3-none-any.whl`.
- SHA-256: `f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13`.
- Source commit: `191854fba83d1c69534f974564af85632372d995`.
- Publisher: `pypa/pip`, `.github/workflows/release.yml`, tag `26.3`.
- [PyPI provenance](https://pypi.org/integrity/pip/26.3/pip-26.3-py3-none-any.whl/provenance).

For an intentional update, obtain official metadata and the artifact over a
verified clean TLS path, match its published digest, and verify its publish
attestation against the release identity/source commit before replacing the wheel,
checksum, receipt and Dockerfile version together. The current bundle verifies
with the existing GitHub CLI (no provider login required):

```sh
gh attestation verify scripts/bootstrap/pip-26.3-py3-none-any.whl \
  --bundle scripts/bootstrap/pip-26.3.sigstore.json \
  --repo pypa/pip \
  --cert-identity https://github.com/pypa/pip/.github/workflows/release.yml@refs/tags/26.3 \
  --source-ref refs/tags/26.3 \
  --source-digest 191854fba83d1c69534f974564af85632372d995 \
  --deny-self-hosted-runners \
  --predicate-type https://docs.pypi.org/attestations/publish/v1
```

Never use `--trusted-host`, disabled certificate verification, or an unverified
mirror. If the official OS update retains the anchor, stop and seek approval for
a distribution-supported explicit distrust procedure.

## Focused verification

```sh
python -B scripts/test_build_trust.py
docker build --no-cache --target trusted-python -t siem-trust-check .
docker build -t siem-release-check .
docker run --rm --network none siem-release-check \
  python /usr/local/bin/verify-build-trust.py
docker run --rm --network none siem-release-check python -m pip check
```

The Python base may remain cached even with rebuilt trust/package layers. Repeat
effective-store, controlled TLS, static collection and mocked webhook checks when
updating this bootstrap. These commands do not establish production readiness.
