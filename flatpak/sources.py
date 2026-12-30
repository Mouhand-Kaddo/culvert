"""Lists Culvert's code and the crates in Cargo.lock as flatpak-builder sources.

The build then needs no network, and the checksum makes it notice changed code.
"""

import hashlib
import json
import sys
import tomllib
from pathlib import Path

VENDOR = "cargo/vendor"
code = Path(sys.argv[2])
packages = tomllib.loads(Path(sys.argv[1]).read_text())["package"]
sources = [{
    "type": "archive",
    "path": str(code.resolve()),
    "sha256": hashlib.sha256(code.read_bytes()).hexdigest(),
    "strip-components": 0,
}]
for package in packages:
    if "source" not in package:
        continue
    name, version, checksum = package["name"], package["version"], package["checksum"]
    folder = f"{VENDOR}/{name}-{version}"
    sources.append({
        "type": "archive",
        "archive-type": "tar-gzip",
        "url": f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
        "sha256": checksum,
        "dest": folder,
    })
    sources.append({
        "type": "inline",
        "contents": json.dumps({"package": checksum, "files": {}}),
        "dest": folder,
        "dest-filename": ".cargo-checksum.json",
    })
sources.append({
    "type": "inline",
    "contents": f'[source.crates-io]\nreplace-with = "vendored"\n[source.vendored]\ndirectory = "{VENDOR}"\n',
    "dest": "cargo",
    "dest-filename": "config.toml",
})
print(json.dumps(sources, indent=1))
