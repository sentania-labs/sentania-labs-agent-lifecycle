#!/usr/bin/env bash
# Isolated release evidence with throwaway keys. Publishes nothing.
# Usage: bash tests/verify_offline.sh WHEEL_DIR [PYTHON3.14]
# Needs git, cosign (v3.1.5) and CPython 3.14 on Linux x86-64 glibc.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
wheels=$(cd "$1" && pwd)
py=${2:-python3.14}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$repo"
tag=v0.0.0
component=agent-lifecycle

offline=()
if unshare -rn true 2>/dev/null; then
  offline=(unshare -rn)
else
  echo "WARNING: no network namespace; network isolation is NOT proven"
fi
cosign version

commit=$("$py" -m tests.release_fixtures "$work/src")
for out in a b; do
  "$py" "$repo/package_release.py" --source "$work/src" --version "$tag" \
    --commit "$commit" --wheels "$wheels" --out "$work/$out" >/dev/null
done
cmp "$work/a/$component-$tag.tar.gz" "$work/b/$component-$tag.tar.gz"
echo "PASS reproducible"
file="$work/a/$component-$tag.tar.gz"
(cd "$work/a" && sha256sum --check --strict "$component-$tag.tar.gz.sha256")

for name in good other; do
  (cd "$work" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix "$name")
done
COSIGN_PASSWORD='' "${offline[@]}" cosign sign-blob --yes --key "$work/good.key" \
  --use-signing-config=false --tlog-upload=false \
  --new-bundle-format --bundle "$file.sigstore.json" "$file"

digest=$(sha256sum "$file" | cut -d' ' -f1)
key_sha=$(sha256sum "$work/good.pub" | cut -d' ' -f1)
other_sha=$(sha256sum "$work/other.pub" | cut -d' ' -f1)
workflow_sha=$(sha256sum "$work/src/.github/workflows/release.yml" | cut -d' ' -f1)

# verify ARCHIVE TAG COMMIT DIGEST KEY KEY_SHA WORKFLOW_SHA
verify() {
  "${offline[@]}" "$py" -m tests.release_check "$1" --tag "$2" --commit "$3" --sha256 "$4" \
    --source "$work/src" --key "$5" --key-sha256 "$6" --bundle "$file.sigstore.json" \
    --workflow-sha256 "$7"
}
# refuse REASON ARGS...: must fail, and for that reason.
refuse() {
  local reason=$1 output
  shift
  if output=$(verify "$@" 2>&1); then
    echo "FAIL accepted: $reason"; exit 1
  fi
  grep -qF -- "rejected: $reason" <<<"$output" || { echo "FAIL $reason: $output"; exit 1; }
  echo "PASS refused: $reason"
}
zero=$(printf '0%.0s' {1..64})
good=("$work/good.pub" "$key_sha")

verify "$file" "$tag" "$commit" "$digest" "${good[@]}" "$workflow_sha"
refuse "signature" "$file" "$tag" "$commit" "$digest" "$work/other.pub" "$other_sha" "$workflow_sha"
refuse "public key pin" "$file" "$tag" "$commit" "$digest" "$work/other.pub" "$key_sha" "$workflow_sha"
cp "$file" "$work/altered"
printf x >>"$work/altered"
refuse "signature" "$work/altered" "$tag" "$commit" "$digest" "${good[@]}" "$workflow_sha"
refuse "archive digest pin" "$file" "$tag" "$commit" "$zero" "${good[@]}" "$workflow_sha"
refuse "workflow pin" "$file" "$tag" "$commit" "$digest" "${good[@]}" "$zero"
refuse "unexpected entry" "$file" v0.0.1 "$commit" "$digest" "${good[@]}" "$workflow_sha"
echo "# changed" >>"$work/src/agent_lifecycle/cli.py"
changed=$("$py" -c 'import sys; from tests.release_fixtures import commit; print(commit(sys.argv[1]))' "$work/src")
refuse "invalid manifest" "$file" "$tag" "$changed" "$digest" "${good[@]}" "$workflow_sha"
echo "Incorrect source bytes and malformed manifests: tests/test_release.py"

# Offline, hash-enforced install into a fresh environment.
mkdir "$work/unpacked"
tar -xzf "$file" -C "$work/unpacked"
root="$work/unpacked/$component-$tag"
"$py" -m venv "$work/venv"
install=(-m pip install --no-cache-dir --no-index --no-deps --only-binary=:all: --require-hashes)
"${offline[@]}" "$work/venv/bin/python" "${install[@]}" \
  --find-links "$root/wheels" -r "$root/requirements.txt"
(cd "$root" && PYTHONPATH="$root" "${offline[@]}" "$work/venv/bin/python" -B -c \
  'import importlib, pkgutil, yaml, agent_lifecycle as a
names = [m.name for m in pkgutil.iter_modules(a.__path__) if m.name != "__main__"]
for name in names: importlib.import_module("agent_lifecycle." + name)
assert len(names) == 14, names  # 16 less __init__ and __main__
assert yaml.__version__ == "6.0.3"')
(cd "$root" && PYTHONPATH="$root" "$work/venv/bin/python" -B -m agent_lifecycle --help >/dev/null)
echo "PASS offline install and import"

mkdir "$work/badwheels"
cp "$root/wheels/"*.whl "$work/badwheels/"
printf x >>"$work/badwheels/"*.whl
"$py" -m venv "$work/venv2"
if "${offline[@]}" "$work/venv2/bin/python" "${install[@]}" \
    --find-links "$work/badwheels" -r "$root/requirements.txt" >"$work/pip.log" 2>&1; then
  echo "FAIL tampered wheel installed"; exit 1
fi
grep -qi "hash" "$work/pip.log" || { cat "$work/pip.log"; exit 1; }
echo "PASS tampered wheel refused"
echo "archive sha256 $digest (fixture commit, not a release pin)"
