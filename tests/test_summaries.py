"""Every module says in one line what it does for a person (module.summary): the lists people pick apps from."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwimodules import modules as modmod  # noqa: E402

JARGON = ("<hostname>", "container", "podman", "reverse proxy", "namespace", "render", "daemon", "keepalived")


class TestSummaries(unittest.TestCase):
    def test_each_module_has_a_short_line_in_usual_words(self):
        ms = modmod.discover()
        for name in ms.names():
            text = ms.get(name).summary
            with self.subTest(name):
                self.assertTrue(text, "module.summary is missing")
                self.assertLessEqual(len(text), 60)
                self.assertFalse(text.endswith("."))
                if name != "portainer":         # (containers are what it shows)
                    self.assertFalse([w for w in JARGON if w in text.lower()])
                self.assertEqual(ms.get(name).as_dict()["summary"], text)


if __name__ == "__main__":
    unittest.main()
