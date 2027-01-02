"""The shipped lifecycle modules import against the shipped routing modules.

Set ROUTING_DIR to the reviewed agent-routing source tree. Only the six modules
that release ships are copied from it. Needs PyYAML.
"""
import ast
import os
import shutil
import subprocess
import sys
import tarfile
import unittest
from pathlib import Path

import package_release as release

from .test_release import TAG, Fixture

ROUTING = os.environ.get("ROUTING_DIR")
ROUTING_MODULES = ("__init__", "__main__", "bindings", "cli", "commitments", "store")
# What lifecycle takes from routing. A change here is a change to the pair.
EXPECTED = {
    ("routing", "BindingUnavailable"),
    ("routing", "Fenced"),
    ("routing", "FileBindings"),
    ("routing", "NotDelivered"),
    ("routing", "Router"),
    ("routing.commitments", "CommitmentRouter"),
    ("routing.store", "LocalInbox"),
}
PROBE = """
import importlib, pathlib, sys
shipped, paired = map(pathlib.Path, sys.argv[1:3])
for spec in sys.argv[3:]:
    module, _, name = spec.partition(":")
    loaded = importlib.import_module(module)
    root = paired if module.split(".")[0] == "routing" else shipped
    assert pathlib.Path(loaded.__file__).is_relative_to(root), loaded.__file__
    assert not name or hasattr(loaded, name), spec
"""


@unittest.skipUnless(ROUTING, "ROUTING_DIR not set")
class PairedImportTest(Fixture):
    def test_shipped_pair_imports(self):
        unpacked = (self.temp / "unpacked").resolve()
        with tarfile.open(self.build(), "r:gz") as tar:
            tar.extractall(unpacked, filter="data")
        shipped = unpacked / f"{release.COMPONENT}-{TAG}"
        paired = (self.temp / "paired").resolve()
        (paired / "routing").mkdir(parents=True)
        for name in ROUTING_MODULES:
            shutil.copyfile(Path(ROUTING) / "routing" / f"{name}.py",
                            paired / "routing" / f"{name}.py")

        # Includes imports made inside functions, which importing alone misses.
        used = set()
        for path in release.SOURCES:
            for node in ast.walk(ast.parse((shipped / path).read_bytes())):
                if isinstance(node, ast.ImportFrom) and not node.level:
                    if node.module.split(".")[0] == "routing":
                        used |= {(node.module, alias.name) for alias in node.names}
                elif isinstance(node, ast.Import):
                    self.assertNotIn("routing", [a.name.split(".")[0] for a in node.names])
        self.assertEqual(used, EXPECTED)

        modules = [path.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
                   for path in release.SOURCES if not path.endswith("__main__.py")]
        specs = modules + [f"{module}:{name}" for module, name in sorted(used)]
        env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(shipped), str(paired)))}
        done = subprocess.run(
            [sys.executable, "-B", "-c", PROBE, str(shipped), str(paired), *specs],
            cwd=self.temp, env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
