#!/usr/bin/env python3
"""Which image of the built-in modules has a newer version than the one it is pinned to.

    tools/image-pins.py [MODULE ...]

For each image setting of the modules (a key with "image" in it, and the cloud module's
image_tag), the registry is asked for its tags with skopeo (`skopeo list-tags`, reading only).
A pin of the form name:VERSION is compared with the newest tag of the same shape (2026.11.0 with
2026.12.0, v5.10.0 with v5.11.0, 4.1.4-r0-ls372 with 4.1.5-r0-ls380); a pin by digest
(name:tag@sha256:...) is compared with what the tag points at now. Nothing is changed: a newer
version is taken by editing its module.yaml, as any change, and released.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MOVING = {"latest", "lts", "sts", "stable", "main", "master", "edge", "nightly", "beta", "dev"}


def images(only=()):
    """[(module, key, image)] of every image setting's default."""
    out = []
    for name in sorted(os.listdir(os.path.join(ROOT, "modules"))):
        if only and name not in only:
            continue
        path = os.path.join(ROOT, "modules", name, "module.yaml")
        if not os.path.isfile(path):
            continue
        with open(path) as fh:
            data = yaml.safe_load(fh) or {}
        settings = {s.get("key"): s.get("default") for s in data.get("settings") or [] if isinstance(s, dict)}
        for key, value in settings.items():
            if key and "image" in key and key != "image_prefix" and key != "image_tag" and isinstance(value, str) and value:
                out.append((name, key, value))
        if "image_prefix" in settings and "image_tag" in settings:      # one tag for several images (Nextcloud AIO)
            out.append((name, "image_tag", "%saio-nextcloud:%s" % (settings["image_prefix"], settings["image_tag"])))
    return out


def split(image):
    """(repository, tag, digest) of an image reference."""
    ref, _, digest = image.partition("@")
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = ref.rsplit(":", 1)
    else:
        repo, tag = ref, ""
    return repo, tag, digest


def shape(tag):
    """A pattern for tags of the same form: the numbers free, the rest as written."""
    return re.compile("^" + re.sub(r"\d+", r"\\d+", re.escape(tag).replace(r"\-", "-")) + "$")


def numbers(tag):
    return [int(n) for n in re.findall(r"\d+", tag)]


def skopeo(*args):
    r = subprocess.run(["skopeo", *args], capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError((r.stderr.strip().splitlines() or ["skopeo failed"])[-1])
    return r.stdout


def look(image):
    """One line: the pin and what is newer, or that it is the newest."""
    repo, tag, digest = split(image)
    if digest:          # what the tag points at now: the digest of its manifest (list), every platform's
        raw = skopeo("inspect", "--raw", "docker://%s:%s" % (repo, tag or "latest"))
        current = "sha256:" + hashlib.sha256(raw.encode()).hexdigest()
        return "the newest" if current == digest else "%s moved: now %s" % (tag or "latest", current)
    if not tag or tag in MOVING:
        return "not pinned (%s)" % (tag or "no tag")
    tags = json.loads(skopeo("list-tags", "docker://" + repo))["Tags"]
    same = [t for t in tags if shape(tag).match(t)]
    newest = max(same, key=numbers) if same else tag
    return "the newest" if numbers(newest) <= numbers(tag) else "newer: %s" % newest


def main(argv):
    only = set(argv[1:])
    rc = 0
    for module, key, image in images(only):
        try:
            said = look(image)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            said, rc = "not asked: %s" % e, 1
        print("%-16s %-20s %s  %s" % (module, key, image, said))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
