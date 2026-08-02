#!/usr/bin/env python3
"""Build the `aws-extended` connector by cloning the vendor AWS connector.

The vendor source is Fortinet proprietary, so it is never committed here. It
is fetched at build time -- from an appliance over SSH, or from a tarball you
already have -- into a gitignored ``vendor/`` directory, then our overlay is
layered on top and a self-contained connector directory plus tarball is
emitted into ``dist/``.

    # fetch the vendor source once, then build
    python3 build.py --from-appliance <pyfsr-alias>
    python3 build.py --from-tarball ~/Downloads/aws_3_1_2.tgz

    # rebuild from the cached vendor copy
    python3 build.py

    # build and install onto a box in the pyfsr registry
    python3 build.py --install <pyfsr-alias>

Nothing in the vendor tree is edited in place: the overlay adds one module and
appends a short footer to ``operations.py`` that registers the new operations
and wraps the four security-group rule operations.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VENDOR = HERE / "vendor"
OVERLAY = HERE / "overlay"
DIST = HERE / "dist"

VENDOR_DIRNAME = "aws_3_1_2"
APPLIANCE_PATH = "/opt/cyops/configs/integrations/connectors"

# Appended to the vendor operations.py. Registers our operations and repairs
# the four security-group rule ops without touching their function bodies.
FOOTER = '''

# --- aws-extended overlay -------------------------------------------------
# Adds the generic passthrough operations and repairs IpProtocol coercion on
# the security-group rule operations. See overlay/generic_action.py.
from .generic_action import (  # noqa: E402
    generic_action,
    generic_resource_action,
    wrap_ip_permissions,
)

aws_operations['generic_action'] = generic_action
aws_operations['generic_resource_action'] = generic_resource_action

for _sg_op in ('authorize_ingress', 'authorize_egress', 'revoke_ingress', 'revoke_egress'):
    if _sg_op in aws_operations:
        aws_operations[_sg_op] = wrap_ip_permissions(aws_operations[_sg_op])
# --- end aws-extended overlay ---------------------------------------------
'''


def fetch_from_appliance(host: str) -> None:
    """Pull the vendor connector directory off an appliance over SSH."""
    VENDOR.mkdir(parents=True, exist_ok=True)
    print(f"fetching {VENDOR_DIRNAME} from {host} ...")
    tgz = VENDOR / f"{VENDOR_DIRNAME}.tgz"
    with open(tgz, "wb") as fh:
        subprocess.run(
            ["ssh", host, f"sudo tar czf - -C {APPLIANCE_PATH} {VENDOR_DIRNAME}"],
            stdout=fh,
            check=True,
        )
    _unpack(tgz)


def fetch_from_tarball(path: str) -> None:
    VENDOR.mkdir(parents=True, exist_ok=True)
    tgz = VENDOR / f"{VENDOR_DIRNAME}.tgz"
    shutil.copy2(path, tgz)
    _unpack(tgz)


def _unpack(tgz: Path) -> None:
    target = VENDOR / VENDOR_DIRNAME
    if target.exists():
        shutil.rmtree(target)
    with tarfile.open(tgz) as tf:
        tf.extractall(VENDOR, filter="data")
    shutil.rmtree(target / "__pycache__", ignore_errors=True)
    print(f"vendor source at {target}")


def build() -> Path:
    src = VENDOR / VENDOR_DIRNAME
    if not src.is_dir():
        sys.exit(
            f"no vendor source at {src}\n"
            "run with --from-appliance <ssh-host> or --from-tarball <path> first"
        )

    patch = json.loads((OVERLAY / "info_patch.json").read_text())
    meta = patch["metadata"]
    name, version = meta["name"], meta["version"]

    # The package folder must be named exactly `name`. The appliance's
    # `<name>_<version>` form is the *installed* layout, not the package
    # layout -- packing it that way makes the import fail with the
    # catch-all "Connector with same name is already active."
    out = DIST / name
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(src, out, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    # 1. info.json -- rename, re-version, append operations.
    info = json.loads((out / "info.json").read_text())

    # Reuse the vendor's assume_role parameter verbatim so our operations behave
    # identically to every other one, including the IAM Role config path.
    assume_role = None
    for op in info.get("operations", []):
        for param in op.get("parameters", []):
            if param.get("name") == "assume_role":
                assume_role = param
                break
        if assume_role:
            break
    if assume_role is None:
        sys.exit("could not find the vendor assume_role parameter -- refusing to build")

    info.update(meta)
    existing = {op["operation"] for op in info.get("operations", [])}
    for op in patch["operations"]:
        if op["operation"] in existing:
            sys.exit(f"vendor already defines {op['operation']} -- refusing to shadow it")
        op = dict(op)
        op["parameters"] = [assume_role] + list(op.get("parameters", []))
        info["operations"].append(op)

    (out / "info.json").write_text(json.dumps(info, indent=2) + "\n")

    # 2. overlay module.
    shutil.copy2(OVERLAY / "generic_action.py", out / "generic_action.py")

    # 3. register the new operations.
    ops_py = out / "operations.py"
    text = ops_py.read_text()
    if "aws-extended overlay" not in text:
        ops_py.write_text(text + FOOTER)

    # 4. the shipped sample playbooks reference the vendor connector name and
    #    would import against 'aws', not this clone. Drop them rather than ship
    #    playbooks that point at the wrong connector.
    playbooks = out / "playbooks"
    if playbooks.exists():
        shutil.rmtree(playbooks)

    # 5. the package must be an importable Python package.
    (out / "__init__.py").touch()

    # Sanity: the overlay module must at least parse.
    compile((out / "generic_action.py").read_text(), "generic_action.py", "exec")

    tgz = DIST / f"{name}_{version.replace('.', '_')}.tgz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(out, arcname=out.name)

    n_ops = len(info["operations"])
    print(f"built {out}  ({n_ops} operations)")
    print(f"tarball {tgz}")
    return out


def install(built: Path, instance: str) -> None:
    """Install the built connector onto a box in the pyfsr registry."""
    try:
        from pyfsr import FortiSOAR  # noqa: F401
    except ImportError:
        sys.exit("pyfsr is not importable -- install it to use --install")
    sys.path.insert(0, str(HERE.parent))
    from _client import client_for  # fortisoar/connectors/_client.py

    client = client_for(instance)
    print(f"installing onto {instance} ...")
    result = client.connectors.install_from_dir(str(built), replace=True, wait=True)
    print(json.dumps(result, indent=2, default=str)[:800])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--from-appliance", metavar="SSH_HOST", help="fetch vendor source from an appliance")
    src.add_argument("--from-tarball", metavar="PATH", help="fetch vendor source from a tarball")
    ap.add_argument("--install", metavar="INSTANCE", help="install onto a pyfsr registry instance after building")
    args = ap.parse_args()

    if args.from_appliance:
        fetch_from_appliance(args.from_appliance)
    elif args.from_tarball:
        fetch_from_tarball(args.from_tarball)

    built = build()

    if args.install:
        install(built, args.install)
    return 0


if __name__ == "__main__":
    sys.exit(main())
