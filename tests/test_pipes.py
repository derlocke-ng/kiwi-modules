"""Scripts that run with pipefail never pipe into `grep -q`."""
import glob
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Pipes(unittest.TestCase):
    def test_no_script_with_pipefail_pipes_into_grep_q(self):
        """grep -q ends at the first match; the program before it is cut off at its next write, and what was found counts as
        not found (backup.sh's restore test, 28 Dec 2026: 13 of 12000 tries on a busy core). `grep ... >/dev/null` reads on."""
        looked, found = 0, []
        for path in glob.glob(os.path.join(ROOT, "modules", "**", "*"), recursive=True):
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            if "pipefail" not in text:
                continue
            looked += 1
            for n, line in enumerate(text.split("\n"), 1):
                if not line.lstrip().startswith("#") and re.search(r"(?<!\|)\|\s*grep\s+(-[a-zA-Z]+\s+)*-[a-zA-Z]*q", line):
                    found.append("%s:%d" % (os.path.relpath(path, ROOT), n))
        self.assertGreater(looked, 10)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
