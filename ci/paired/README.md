# Paired routing snapshot

`routing/` contains the exact six modules shipped from the reviewed
`agent-routing` commit `e9a0a433a44fe25b4547dafc542dab53a1103ba6`. The module
bytes are pinned by `SHA256SUMS` and `REVISION` pins the source revision.
`verify.py` checks both and rejects missing, extra, altered or non-regular
entries in `routing/`.

Do not edit the six modules or `SHA256SUMS` in place. A routed change replaces
the snapshot and its pins together.

Offline verification and the mandatory paired tests:

```sh
python3 -B ci/paired/verify.py
sha256sum --check --strict ci/paired/SHA256SUMS
python3 -B -m unittest tests.test_paired_snapshot -v
ROUTING_DIR="$PWD/ci/paired" PYTHONPATH="$PWD:$PWD/ci/paired" \
  python3 -B tests/run_required.py -v
```

The required runner excludes only the explicitly opt-in private pickup proofs
(`AGENT_LIFECYCLE_PICKUP_PROOF=1`) and fails if any other required test is
skipped.
