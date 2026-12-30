"""Runs as a normal user on a real system and uses the installed Flatpak exactly as its window does."""

import json
import subprocess
import sys
import time
from pathlib import Path

APP = "io.github.mouhand_kaddo.Culvert"
folder = Path.home() / "vpns"
place = subprocess.run(["flatpak", "info", "--show-location", APP], capture_output=True, text=True, check=True).stdout.strip()
START = ["flatpak", "run", "--command=flatpak-spawn", APP, "--host", "--directory=/", "/bin/sh", f"{place}/files/libexec/culvert/start.sh"]
failures = []


def check(label, actual, expected=True):
    print(("ok    " if actual == expected else "FAIL  ") + f"{label}: {actual}", flush=True)
    if actual != expected:
        failures.append(label)


def output(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=30).stdout.strip()


def lookup(name):
    return output("timeout", "8", "getent", "ahostsv4", name).split(" ")[0]


def page(address):
    return output("curl", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", address)


class Vpn:
    def __init__(self, file, all_traffic=False):
        self.request = {"config": (folder / file).read_text(), "all_traffic": all_traffic}
        self.seen = []

    def __enter__(self):
        self.process = subprocess.Popen(START, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.tell(self.request)
        return self

    def tell(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def wait(self, kind, **wanted):
        for line in self.process.stdout:
            self.seen.append(line.strip())
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event["event"] == "password" and event["request"].startswith("Need"):
                self.tell({"command": "answer", "realm": "Auth", "username": "demo", "password": "demo"})
            if event["event"] == kind and all(event.get(key) == value for key, value in wanted.items()):
                return event
        raise SystemExit(f"FAIL  never saw {kind} {wanted}\n" + "\n".join(self.seen[-25:]))

    def __exit__(self, *_):
        self.process.stdin.close()
        self.process.stdout.read()
        self.process.wait(20)


def names_file():
    return Path("/etc/resolv.conf").read_text()


names_before = names_file()
has_merging = output("systemctl", "is-active", "systemd-resolved") == "active"
print("DNS by", "systemd-resolved" if has_merging else "resolv.conf", flush=True)
check("before: website", page("https://example.com"), "200")
for file, address in (("Demo office.ovpn", "10.86.0.1"), ("Demo WireGuard.conf", "10.87.0.1")):
    with Vpn(file) as vpn:
        vpn.wait("state", state="CONNECTED")
        check(f"{file}: names", vpn.wait("names")["plan"], "both" if has_merging else "internal-only")
        check(f"{file}: website still works", page("https://example.com"), "200")
        if has_merging:
            check(f"{file}: name inside", lookup("intranet.corp.test"), address)
            check(f"{file}: page inside", page("http://intranet.corp.test"), "200")
    with Vpn(file, all_traffic=True) as vpn:
        vpn.wait("state", state="CONNECTED")
        check(f"{file}: everything inside", vpn.wait("internet")["path"], "vpn")
        vpn.wait("names")
        check(f"{file}: everything: page inside", page("http://intranet.corp.test"), "200")
        check(f"{file}: everything: website is outside", page("https://example.com"), "000")
    check(f"{file}: off: website", page("https://example.com"), "200")
    check(f"{file}: off: device gone", Path("/sys/class/net/culvert0").exists(), False)
    check(f"{file}: off: DNS as before", names_file() == names_before)
sys.exit(bool(failures))
