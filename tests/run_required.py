"""Run the mandatory ordinary suite and fail on any skip or missing required module.

Only the explicitly opt-in private pickup proofs (AGENT_LIFECYCLE_PICKUP_PROOF=1,
which need a private PID namespace and separate uids) and the bridge proof
(BRIDGE_DIR, a tree this repository does not pin) are excluded. The paired
routing snapshot must be checked out, ROUTING_DIR must name it, and PYTHONPATH
must expose both the repository and the snapshot.
"""
import argparse
import importlib.util
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PRIVATE_PROOF_MODULES = frozenset(
    {
        "tests.test_broker_feed",
        "tests.test_isolated_pickup",
        "tests.test_native_pickup",
        "tests.test_run_bridge",
        "tests.test_three_uid",
    }
)
REQUIRED_MODULES = (
    "tests.test_evidence",
    "tests.test_issuer",
    "tests.test_paired_snapshot",
    "tests.test_paired_imports",
    "tests.test_routing_broker",
    "tests.test_run",
    "tests.test_service",
)


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def require_environment():
    routing_dir = os.environ.get("ROUTING_DIR")
    if not routing_dir:
        raise RuntimeError("ROUTING_DIR is required")
    expected = (REPO / "ci" / "paired").resolve()
    if Path(routing_dir).resolve() != expected:
        raise RuntimeError(f"ROUTING_DIR must name {expected}")

    pythonpath = os.environ.get("PYTHONPATH", "")
    entries = {Path(entry).resolve() for entry in pythonpath.split(os.pathsep) if entry}
    for needed in (REPO.resolve(), expected):
        if needed not in entries:
            raise RuntimeError(f"PYTHONPATH must include {needed}")

    verify_path = expected / "verify.py"
    spec = importlib.util.spec_from_file_location("ci_paired_verify", verify_path)
    verify = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verify)
    verify.verify(expected)

    import agent_lifecycle
    import routing

    package = Path(agent_lifecycle.__file__).resolve()
    if not package.is_relative_to(REPO / "agent_lifecycle"):
        raise RuntimeError(f"agent_lifecycle imported from outside the repository: {package}")
    routing_package = Path(routing.__file__).resolve()
    if not routing_package.is_relative_to(expected / "routing"):
        raise RuntimeError(
            f"routing imported from outside the pinned snapshot: {routing_package}"
        )


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started_ids = []

    def startTest(self, test):
        self.started_ids.append(test.id())
        super().startTest(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    options = parser.parse_args(argv)
    try:
        require_environment()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    loader = unittest.TestLoader()
    discovered = loader.discover(str(REPO), pattern="test_*.py", top_level_dir=str(REPO))
    selected = [
        test
        for test in flatten(discovered)
        if type(test).__module__ not in PRIVATE_PROOF_MODULES
    ]
    runner = unittest.TextTestRunner(
        verbosity=2 if options.verbose else 1, resultclass=Result
    )
    result = runner.run(unittest.TestSuite(selected))

    ok = result.wasSuccessful()
    if result.skipped:
        ok = False
        print("error: required tests were skipped:", file=sys.stderr)
        for test, reason in result.skipped:
            print(f"  {test.id()}: {reason}", file=sys.stderr)
    started = set(result.started_ids)
    for module in REQUIRED_MODULES:
        count = sum(1 for test_id in started if test_id.startswith(module + "."))
        if count == 0:
            ok = False
            print(f"error: no required tests ran from {module}", file=sys.stderr)
    if result.testsRun == 0:
        ok = False
        print("error: no tests ran", file=sys.stderr)
    if not ok:
        return 1
    print(
        f"OK: {result.testsRun} required tests passed; "
        "only opt-in private proofs were excluded"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
