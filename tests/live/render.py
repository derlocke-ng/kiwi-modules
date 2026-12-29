"""render.py DIR: the accounts setup and the TURN server's settings as a machine gets them, for the drills beside this file."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
for k in [k for k in os.environ if k.startswith("KIWI_")]:      # (an image can name older modules)
    del os.environ[k]
from kiwimodules import modules  # noqa: E402

d = sys.argv[1]
base = {"vpn-server": {}, "reverse-proxy": {"network_mode": "vpn-server"}}


def stack(config):
    cfg = dict(base, **config)
    return modules.Renderer().render(modules.StackSpec("master", "box.home", list(cfg), domain="home", vpn_ip="10.8.0.1",
                                                       module_config=cfg, docker_dir=d))


b = stack({"accounts": {"signup": True}})
ip = next(iter(b.compose["services"]["km-accounts"]["networks"].values()))["ipv4_address"]
for name, text in (("accounts.sh", b.files["kiwi/accounts.sh"][0].replace("https://%s:8443" % ip, "https://127.0.0.1:18443")),
                   ("accounts-without.sh", stack({"accounts": {"signup": False, "self_rename": True}}).files["kiwi/accounts.sh"][0].replace("https://%s:8443" % ip, "https://127.0.0.1:18443")),
                   ("turnserver.conf", stack({"turn": {}}).files["km-turn/turnserver.conf"][0])):
    with open(os.path.join(d, name), "w") as f:
        f.write(text)
print(stack({"turn": {}}).compose["services"]["km-turn"]["image"])
