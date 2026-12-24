#!/usr/bin/env python3
"""Check which lcov tracefiles `make dist-cov-report` merges."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]

# Stub lcov: `-o OUT -a IN...` writes the input paths to OUT, one per
# line.  Stub genhtml: creates OUTDIR/index.html.
FAKE_LCOV = """#!/bin/sh
out=
: > "$0.inputs"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -a) echo "$2" >> "$0.inputs"; shift ;;
  esac
  shift
done
[ -n "$out" ] && mv "$0.inputs" "$out"
exit 0
"""
FAKE_GENHTML = """#!/bin/sh
mkdir -p "$2" && touch "$2/index.html"
"""


class DistCovReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="firedancer-dist-cov-test-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.lcov = self.base / "fake-lcov"
        self.genhtml = self.base / "fake-genhtml"
        self.lcov.write_text(FAKE_LCOV)
        self.genhtml.write_text(FAKE_GENHTML)
        self.lcov.chmod(0o755)
        self.genhtml.chmod(0o755)
        self.profiles = {}
        for name in ("current", "stale"):
            path = self.base / name / "cov" / "cov.lcov"
            path.parent.mkdir(parents=True)
            path.write_text(name + "\n")
            os.utime(path, (1_000_000_000, 1_000_000_000))
            self.profiles[name] = path
        self.aggregate = self.base / "cov" / "cov.lcov"

    def run_report(self, *objdirs):
        args = ["make", "-C", str(REPO), "--no-print-directory",
                "BASEDIR=" + str(self.base),
                "LCOV=" + str(self.lcov), "GENHTML=" + str(self.genhtml)]
        if objdirs:
            args.append("OBJDIRS=" + " ".join(str(self.base / d) for d in objdirs))
        args.append("dist-cov-report")
        env = {k: v for k, v in os.environ.items()
               if k not in ("OBJDIRS", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
        result = subprocess.run(args, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return sorted(self.aggregate.read_text().split())

    def assert_inputs_untouched(self):
        for name, path in self.profiles.items():
            self.assertEqual(path.read_text(), name + "\n")
            self.assertEqual(path.stat().st_mtime, 1_000_000_000)

    def test_objdirs_selects_profiles(self):
        self.assertEqual(self.run_report("current"), [str(self.profiles["current"])])
        self.assert_inputs_untouched()

    def test_narrowing_objdirs_regenerates_aggregate(self):
        both = sorted(str(p) for p in self.profiles.values())
        self.assertEqual(self.run_report("current", "stale"), both)
        self.assertEqual(self.run_report("current"), [str(self.profiles["current"])])
        self.assert_inputs_untouched()

    def test_without_objdirs_merges_every_profile(self):
        both = sorted(str(p) for p in self.profiles.values())
        self.assertEqual(self.run_report(), both)
        self.assert_inputs_untouched()


if __name__ == "__main__":
    unittest.main()
