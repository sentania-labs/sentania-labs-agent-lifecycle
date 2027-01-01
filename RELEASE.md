# Release

**Publication is disabled** (`if: false` in `.github/workflows/release.yml`). Nothing
has been released, and the hosted workflow has never run.

## Assets

For tag `vX.Y.Z`: `agent-lifecycle-vX.Y.Z.tar.gz`, `.tar.gz.sha256` and
`.tar.gz.sigstore.json`. The archive holds the 16 modules, `requirements.txt` (from
`requirements-release.lock`), one PyYAML wheel and `manifest.json`. The wheel is for
CPython 3.14, Linux x86-64 glibc only.

## Prerequisites before removing `if: false`

1. Private repository, protected `main` and `v*` tags, immutable releases on.
2. Environment `release`, restricted to version tags, with reviewers, holding secrets
   `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` and variable `COSIGN_PUBLIC_KEY`.
3. Receiver support for this contract is reviewed (module list, wheel, lock).
4. `tests/verify_offline.sh` passes, and the change is independently reviewed.

## Consumer trust

The receiver gets these from review, **outside the release**. Nothing downloaded may
supply them:

- SHA-256 of the public key (PEM, one trailing LF), key obtained independently
- SHA-256 of `release.yml` at the released commit
- tag, full commit, archive SHA-256, first-attempt run id

```sh
cosign verify-blob --offline --key cosign.pub --insecure-ignore-tlog=true \
  --new-bundle-format --bundle agent-lifecycle-vX.Y.Z.tar.gz.sigstore.json \
  agent-lifecycle-vX.Y.Z.tar.gz
```

A private-key signature proves neither workflow identity nor signing time.

## Offline install

```sh
python3.14 -m venv venv
venv/bin/python -m pip install --no-index --find-links wheels --require-hashes \
  --no-deps -r requirements.txt
```

## Evidence

```sh
python3 -B -m unittest discover
python3.14 -m pip download --require-hashes --only-binary=:all: --no-deps \
  -r requirements-release.lock -d /tmp/wheels   # the only step that uses the network
bash tests/verify_offline.sh /tmp/wheels
ROUTING_DIR=/path/to/agent-routing python3.14 -B -m unittest tests.test_paired_imports -v
```

The paired import test is skipped without `ROUTING_DIR`, and needs PyYAML.

## Tested pair

Supervised integration needs **both** release pins independently verified.

| Component | Tag | Commit | Archive SHA-256 |
|---|---|---|---|
| agent-lifecycle | pending | pending | pending |
| agent-routing | pending | pending | pending |
