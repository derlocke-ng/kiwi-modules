"""The copies of Docker Hub's images (images/mirror/images.txt): what a master and the core parts need is all there.

The research of 13 Dec 2026: Tor's image was on Docker Hub only, and one image that cannot be pulled stops a stack's
first start, which a master in RAM does at every boot."""
import os
import re
import unittest

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def mirrored():
    with open(os.path.join(ROOT, "images", "mirror", "images.txt")) as fh:
        return {ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")}


def hub_images(module):
    """Docker Hub images a module names (its settings' defaults and its templates), as images.txt writes them."""
    found = set()
    d = os.path.join(ROOT, "modules", module)
    for name in os.listdir(d):
        with open(os.path.join(d, name), errors="replace") as fh:
            for ref in re.findall(r"docker\.io/([a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?)", fh.read()):
                found.add(ref if ":" in ref else ref + ":latest")
    return found


class MirrorListTest(unittest.TestCase):
    def test_core_modules_images_are_all_copied(self):
        core = []
        for module in sorted(os.listdir(os.path.join(ROOT, "modules"))):
            path = os.path.join(ROOT, "modules", module, "module.yaml")
            if os.path.isfile(path):
                with open(path) as fh:
                    if re.search(r"^\s*category:\s*core\s*$", fh.read(), re.M):
                        core.append(module)
        self.assertIn("vpn-server", core)
        have = mirrored()
        missing = {m: sorted(hub_images(m) - have) for m in core + ["tor"] if hub_images(m) - have}
        self.assertEqual(missing, {}, "add them to images/mirror/images.txt")

    def test_the_list_is_one_image_with_a_tag_per_line(self):
        for line in mirrored():
            self.assertRegex(line, r"^[a-z0-9._-]+/[a-z0-9._/-]+:[A-Za-z0-9._-]+$")

    def test_the_vpn_clients_image_is_one_version(self):
        """Every machine's way into the VPN: another gluetun comes with a release, not with the next pull."""
        with open(os.path.join(ROOT, "modules", "vpn-client", "module.yaml")) as fh:
            image = next(s["default"] for s in yaml.safe_load(fh)["settings"] if s["key"] == "image")
        self.assertRegex(image, r"^docker\.io/qmcgaw/gluetun:v\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
