"""Runs inside a client container and drives the real root helper."""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

PROGRAMS = Path("/app/target/release")
HELPER = str(PROGRAMS / "culvert-helper")
MERGES = sys.argv[1] == "resolved"
failures = []


def lookup(name):
    try:
        return socket.gethostbyname_ex(name)[2][0]
    except OSError:
        return None


class Vpn:
    def __init__(self, name, names=None, all_traffic=False):
        self.config = subprocess.run([PROGRAMS / "examples/prepare", next(Path("/profiles").glob(f"{name}.*"))], capture_output=True, text=True, check=True).stdout
        self.names = names
        self.all_traffic = all_traffic
        self.log = []

    def __enter__(self):
        self.process = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.tell({"config": self.config, "names": self.names, "all_traffic": self.all_traffic})
        return self

    def tell(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def wait(self, kind, **wanted):
        for line in self.process.stdout:
            event = json.loads(line)
            self.log.append(event)
            if event["event"] == kind and all(event.get(key) == value for key, value in wanted.items()):
                return event
        raise AssertionError(f"never saw {kind} {wanted}\n" + "\n".join(map(str, self.log[-30:])))

    def answer(self, username, password):
        self.tell({"command": "answer", "realm": "Auth", "username": username, "password": password})

    def __exit__(self, *_):
        self.process.stdin.close()
        self.process.stdout.read()
        self.process.wait(20)


def check(label, actual, expected):
    print(("ok    " if actual == expected else "FAIL  ") + f"{label}: {actual}")
    if actual != expected:
        failures.append(label)


def check_home():
    check("  after: home name", lookup("home.test"), "192.0.2.11")
    check("  after: website", lookup("example.com"), "192.0.2.10")
    check("  after: VPN name is gone", lookup("intranet.corp.test"), None)
    check("  after: device is gone", Path("/sys/class/net/culvert0").exists(), False)


def scenario(name, plan, lookups, names=None):
    print(f"== {name} {names or ''}")
    with Vpn(name, names) as vpn:
        event = vpn.wait("names")
        check("  plan", event["plan"], plan)
        for host, address in lookups.items():
            check(f"  {host}", lookup(host), address)
    check_home()


original = Path("/etc/resolv.conf").read_text()
original_routes = subprocess.run(["ip", "route"], capture_output=True, text=True).stdout
check_home()
INTRANET = {1: "10.81.0.1", 2: "10.82.0.1", 3: "10.83.0.1", 5: "10.85.0.1", 6: "10.86.0.1"}

if MERGES:
    scenario("split", "both", {"intranet.corp.test": INTRANET[1], "wiki.other.test": INTRANET[1], "example.com": "192.0.2.10", "home.test": "192.0.2.11"})
    print("== short names")
    with Vpn("split") as vpn:
        vpn.wait("names")
        found = subprocess.run(["resolvectl", "query", "intranet"], capture_output=True, text=True).stdout
        check("  intranet", INTRANET[1] in found, True)
    scenario("full", "everything", {"intranet.corp.test": INTRANET[2], "example.com": "192.0.2.20", "home.test": None})
    scenario("full-private", "both", {"intranet.corp.test": INTRANET[3], "example.com": "192.0.2.10"})
    scenario("split", "only-domains", {"intranet.corp.test": INTRANET[1], "wiki.other.test": None, "example.com": "192.0.2.10"},
             {"mode": "custom", "servers": ["10.81.0.1"], "domains": ["corp.test"]})
    version = subprocess.run(["openvpn", "--version"], capture_output=True, text=True).stdout
    if not version.startswith("OpenVPN 2.5"):
        scenario("domains", "only-domains", {"intranet.corp.test": INTRANET[5], "wiki.other.test": None, "example.com": "192.0.2.10"})
else:
    scenario("split", "internal-only", {"example.com": "192.0.2.10", "home.test": "192.0.2.11"})
    scenario("full", "everything", {"intranet.corp.test": INTRANET[2], "example.com": "192.0.2.20"})
scenario("dead", "not-answering", {"example.com": "192.0.2.10"})
scenario("split", "untouched", {"example.com": "192.0.2.10", "intranet.corp.test": None}, {"mode": "leave"})

print("== sign-in: wrong password, then right one")
with Vpn("login") as vpn:
    vpn.wait("password", request="Need 'Auth' username/password")
    vpn.answer("demo", "wrong")
    check("  refused", vpn.wait("password")["request"][:19], "Verification Failed")
    vpn.wait("password", request="Need 'Auth' username/password")
    vpn.answer("demo", "demo")
    vpn.wait("state", state="CONNECTED")
    vpn.wait("names")

print("== sign-in with a code and awkward characters")
with Vpn("code") as vpn:
    request = vpn.wait("password")["request"]
    check("  prompt", request.endswith("SC:1,Enter your 6-digit code"), True)
    from base64 import b64encode
    vpn.answer("demo", f"SCRV1:{b64encode(b'p\"a' + bytes([92]) + b'ss').decode()}:{b64encode(b'123456').decode()}")
    check("  connected", vpn.wait("state", state="CONNECTED")["state"], "CONNECTED")

def device_towards(address):
    route = subprocess.run(["ip", "-json", "route", "get", address], capture_output=True, text=True).stdout
    return json.loads(route)[0]["dev"] if route.strip() else None


def check_everything_inside(when):
    for address in ("1.1.1.1", "2606:4700:4700::1111"):
        check(f"  {when}: {address}", device_towards(address), "culvert0")
    check(f"  {when}: home device {neighbour}", device_towards(neighbour), "eth0")


print("== everything through the VPN")
home_network = json.loads(subprocess.run(["ip", "-json", "-4", "addr", "show", "eth0"], capture_output=True, text=True).stdout)
neighbour = home_network[0]["addr_info"][0]["local"].rsplit(".", 1)[0] + ".250"
check("  before: neighbour", device_towards(neighbour), "eth0")
with Vpn("split", all_traffic=True) as vpn:
    check("  internet", vpn.wait("internet")["path"], "vpn")
    check("  plan", vpn.wait("names")["plan"], "everything")
    check_everything_inside("on")
    for host, address in {"intranet.corp.test": INTRANET[1], "example.com": None, "home.test": None}.items():
        check(f"  {host}", lookup(host), address)
    subprocess.run(["pkill", "-USR1", "-x", "openvpn"])
    vpn.wait("state", state="RECONNECTING")
    check_everything_inside("reconnecting")
    vpn.wait("names")
    check("  back: intranet.corp.test", lookup("intranet.corp.test"), INTRANET[1])
check_home()
check("  after: neighbour", device_towards(neighbour), "eth0")
with Vpn("dead", all_traffic=True) as vpn:
    check("  silent VPN DNS: plan", vpn.wait("names")["plan"], "everything")
    answer = subprocess.run(["timeout", "8", "getent", "hosts", "example.com"], capture_output=True, text=True).stdout
    check("  silent VPN DNS: no other DNS is asked", answer, "")
check_home()
with Vpn("split") as vpn:
    check("  option off: internet", vpn.wait("internet")["path"], "outside")

print("== WireGuard")
wireguard = f"wireguard-{sys.argv[2]}"
with Vpn(wireguard) as vpn:
    check("  connected", vpn.wait("state", state="CONNECTED")["address"].startswith("10.87.0."), True)
    check("  internet", vpn.wait("internet")["path"], "outside")
    check("  plan", vpn.wait("names")["plan"], "both" if MERGES else "internal-only")
    check("  website", lookup("example.com"), "192.0.2.10")
    if MERGES:
        check("  intranet", lookup("intranet.corp.test"), "10.87.0.1")
check_home()
with Vpn(wireguard, all_traffic=True) as vpn:
    check("  everything: internet", vpn.wait("internet")["path"], "vpn")
    check("  everything: plan", vpn.wait("names")["plan"], "everything")
    check_everything_inside("everything")
    check("  everything: intranet", lookup("intranet.corp.test"), "10.87.0.1")
    check("  everything: website", lookup("example.com"), None)
    check("  no scripts ran", Path("/tmp/evil").exists(), False)
check_home()
check("  after: neighbour", device_towards(neighbour), "eth0")
routes = subprocess.run(["ip", "route"], capture_output=True, text=True).stdout
check("  after: routes are as before", routes, original_routes)

print("== self-repair")
with Vpn("full") as vpn:
    vpn.wait("names")
    if MERGES:
        subprocess.run(["resolvectl", "revert", "culvert0"])
    else:
        Path("/etc/resolv.conf").write_text(original)
    check("  broken on purpose", lookup("intranet.corp.test"), None)
    time.sleep(24)
    check("  repaired", lookup("intranet.corp.test"), INTRANET[2])
check_home()

print("== system shutdown stops everything cleanly")
with Vpn("full") as vpn:
    vpn.wait("names")
    vpn.process.terminate()
    vpn.wait("ended")
check_home()

print("== second app is told to wait; helper killed; next start cleans up")
with Vpn("full") as vpn:
    vpn.wait("names")
    with Vpn("split") as other:
        check("  busy", other.wait("problem")["code"], "busy")
    vpn.process.kill()
    time.sleep(3)
    check("  openvpn stopped too", subprocess.run(["pgrep", "-x", "openvpn"], capture_output=True).returncode, 1)
with Vpn("split") as vpn:
    vpn.wait("names")
check_home()
check("resolv.conf unchanged", Path("/etc/resolv.conf").read_text(), original)

print("== dangerous request")
bad = subprocess.run([HELPER], input=json.dumps({"config": "client\nremote a 1\nup /bin/sh\n"}) + "\n", capture_output=True, text=True)
check("  refused", "not allowed" in bad.stdout, True)
sys.exit(1 if failures else 0)
