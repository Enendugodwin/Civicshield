#!/usr/bin/env python3
"""Provision CivicShield on Oracle Cloud Always Free (home region, free shapes).

Idempotently creates:
  - VCN (10.0.0.0/16) with DNS
  - Internet Gateway + default route 0.0.0.0/0 -> IGW
  - public subnet (10.0.0.0/24)
  - security list ingress for SSH (22) and the app port (default 8080)
Then retries launching an Always Free-eligible instance until capacity is
available (out-of-capacity is temporary and can take days):
  1. VM.Standard.A1.Flex  1 OCPU / 6 GB   (Ubuntu 24.04 arm64)
  2. VM.Standard.A1.Flex  2 OCPU / 12 GB  (Ubuntu 24.04 arm64)
  3. VM.Standard.E2.1.Micro              (Ubuntu 24.04 x86_64)

Uses only the `oci` CLI and your ~/.oci/config. Never creates paid shapes,
extra block volumes, or resources outside the Always Free limits.

Usage:
  python deploy/oracle/always_free_up.py --oci /path/to/oci --ssh-key ~/.ssh/oracle_civicshield.pub
"""
from __future__ import annotations

import argparse
import configparser
import json
import os
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_DISPLAY_NAME = "civicshield-vps"
VCN_NAME = "civicshield-vcn"
SUBNET_NAME = "civicshield-subnet"
IGW_NAME = "civicshield-igw"
VCN_CIDR = "10.0.0.0/16"
SUBNET_CIDR = "10.0.0.0/24"
STATE_PATH = Path.home() / ".oci" / "civicshield-instance.json"


def load_oci_config(path: Path) -> dict:
    cp = configparser.ConfigParser()
    cp.read(path)
    sec = cp[cp.default_section] if cp.default_section in cp else cp["DEFAULT"]
    return {k: v for k, v in sec.items()}


class OCI:
    def __init__(self, cli: str, env: dict | None = None):
        self.cli = cli
        self.env = env
        self.log_path = Path(os.environ.get("CIVICSHIELD_ORACLE_LOG", Path.home() / ".oci" / "civicshield-oracle.log"))
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, msg: str) -> None:
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}"
        print(line, flush=True)
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    def run(self, args: list[str], check: bool = True, timeout: int = 180) -> dict:
        cmd = [self.cli, "--no-retry", *args, "--output", "json"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=self.env)
        if p.returncode != 0:
            if check:
                raise RuntimeError(f"oci {' '.join(args[:3])} failed: {p.stderr.strip() or p.stdout.strip()}")
            return {"_error": (p.stderr or p.stdout).strip(), "_returncode": p.returncode}
        try:
            out = json.loads(p.stdout or "{}")
        except ValueError:
            out = {"_raw": p.stdout}
        if check:
            return out.get("data", out)
        return out

    def try_launch(self, args: list[str]) -> tuple[bool, dict, str]:
        cmd = [self.cli, "--no-retry", *args, "--output", "json"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=240, env=self.env)
        except subprocess.TimeoutExpired:
            return False, {}, "launch request timed out (may still be processing; will re-check existing instance next pass)"
        if p.returncode == 0:
            try:
                return True, json.loads(p.stdout or "{}").get("data", {}), ""
            except ValueError:
                return True, {"_raw": p.stdout}, ""
        return False, {}, (p.stderr or p.stdout or "unknown error").strip()


def ensure_vcn(o: OCI, tenancy: str) -> dict:
    vcns = o.run(["network", "vcn", "list", "--compartment-id", tenancy])
    vcn = next((v for v in vcns if v.get("display-name") == VCN_NAME), None)
    if vcn is None:
        o.log(f"creating VCN {VCN_NAME} ({VCN_CIDR})")
        vcn = o.run(["network", "vcn", "create", "--compartment-id", tenancy,
                     "--cidr-block", VCN_CIDR, "--display-name", VCN_NAME,
                     "--dns-label", "civicshield"])
    else:
        o.log(f"using existing VCN {VCN_NAME} ({vcn['id']})")
    return vcn


def ensure_igw_and_route(o: OCI, tenancy: str, vcn: dict) -> None:
    igws = o.run(["network", "internet-gateway", "list", "--compartment-id", tenancy,
                  "--vcn-id", vcn["id"]])
    igw = next((x for x in igws if x.get("display-name") == IGW_NAME), None)
    if igw is None:
        o.log(f"creating internet gateway {IGW_NAME}")
        igw = o.run(["network", "internet-gateway", "create", "--compartment-id", tenancy,
                     "--vcn-id", vcn["id"], "--is-enabled", "true", "--display-name", IGW_NAME])
    rt_id = vcn.get("default-route-table-id")
    if not rt_id:
        vcn = o.run(["network", "vcn", "get", "--vcn-id", vcn["id"]])
        rt_id = vcn["default-route-table-id"]
    rt = o.run(["network", "route-table", "get", "--rt-id", rt_id])
    rules = rt.get("route-rules") or []
    if not any(r.get("destination") == "0.0.0.0/0" and r.get("network-entity-id") == igw["id"] for r in rules):
        o.log("adding default route 0.0.0.0/0 -> internet gateway")
        rules.append({"destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
                      "networkEntityId": igw["id"]})
        o.run(["network", "route-table", "update", "--rt-id", rt_id,
               "--route-rules", json.dumps(rules), "--force"])


def ensure_subnet(o: OCI, tenancy: str, vcn: dict) -> dict:
    subnets = o.run(["network", "subnet", "list", "--compartment-id", tenancy,
                     "--vcn-id", vcn["id"]])
    subnet = next((s for s in subnets if s.get("display-name") == SUBNET_NAME), None)
    if subnet is None:
        o.log(f"creating public subnet {SUBNET_NAME} ({SUBNET_CIDR})")
        subnet = o.run(["network", "subnet", "create", "--compartment-id", tenancy,
                        "--vcn-id", vcn["id"], "--cidr-block", SUBNET_CIDR,
                        "--display-name", SUBNET_NAME, "--dns-label", "civicshield"])
    return subnet


def ensure_security_rules(o: OCI, vcn: dict, app_port: int) -> None:
    sl_id = vcn.get("default-security-list-id")
    if not sl_id:
        vcn = o.run(["network", "vcn", "get", "--vcn-id", vcn["id"]])
        sl_id = vcn["default-security-list-id"]
    sl = o.run(["network", "security-list", "get", "--security-list-id", sl_id])
    ingress = list(sl.get("ingress-security-rules") or [])

    def has_port(port: int) -> bool:
        for r in ingress:
            if r.get("source") != "0.0.0.0/0" or str(r.get("protocol")) != "6":
                continue
            tcp = r.get("tcp-options") or {}
            rng = tcp.get("destination-port-range") or {}
            if rng.get("min") == port and rng.get("max") == port:
                return True
        return False

    changed = False
    for port in (22, app_port):
        if not has_port(port):
            ingress.append({
                "source": "0.0.0.0/0", "protocol": "6", "isStateless": False,
                "tcpOptions": {"destinationPortRange": {"min": port, "max": port}},
                "description": "CivicShield (SSH)" if port == 22 else f"CivicShield web ({port})",
            })
            changed = True
    if changed:
        o.log(f"opening ingress TCP {sorted({22, app_port})} on default security list")
        o.run(["network", "security-list", "update", "--security-list-id", sl_id,
               "--ingress-security-rules", json.dumps(ingress), "--force"])


def find_image(o: OCI, tenancy: str, shape: str) -> str:
    images = o.run(["compute", "image", "list", "--compartment-id", tenancy,
                    "--operating-system", "Canonical Ubuntu",
                    "--operating-system-version", "24.04",
                    "--shape", shape, "--sort-by", "TIMECREATED", "--sort-order", "DESC"])
    if not images:
        raise RuntimeError(f"no Ubuntu 24.04 image found for shape {shape}")
    return images[0]["id"]


def live_instance(o: OCI, tenancy: str, name: str) -> dict | None:
    rows = o.run(["compute", "instance", "list", "--compartment-id", tenancy,
                  "--display-name", name], check=False)
    if isinstance(rows, dict) and rows.get("_error"):
        return None
    for inst in rows or []:
        if inst.get("lifecycle-state") not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def wait_running_and_ip(o: OCI, instance_id: str, timeout_s: int = 900) -> dict:
    deadline = time.time() + timeout_s
    state = "UNKNOWN"
    while time.time() < deadline:
        inst = o.run(["compute", "instance", "get", "--instance-id", instance_id])
        state = inst.get("lifecycle-state", state)
        o.log(f"instance state: {state}")
        if state == "RUNNING":
            vnics = o.run(["compute", "instance", "list-vnics", "--instance-id", instance_id])
            pub = vnics[0].get("public-ip") if vnics else ""
            priv = vnics[0].get("private-ip") if vnics else ""
            info = {"id": instance_id, "state": state, "public_ip": pub, "private_ip": priv,
                    "shape": inst.get("shape"), "display_name": inst.get("display-name")}
            STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
            STATE_PATH.write_text(json.dumps(info, indent=2), encoding="utf-8")
            return info
        if state in ("TERMINATED", "TERMINATING"):
            return {"id": instance_id, "state": state, "public_ip": ""}
        time.sleep(15)
    return {"id": instance_id, "state": state, "public_ip": ""}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--oci", default=os.environ.get("OCI_CLI", "oci"))
    ap.add_argument("--config", default=str(Path.home() / ".oci" / "config"))
    ap.add_argument("--ssh-key", default=str(Path.home() / ".ssh" / "oracle_civicshield.pub"))
    ap.add_argument("--display-name", default=DEFAULT_DISPLAY_NAME)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--setup-only", action="store_true")
    ap.add_argument("--once", action="store_true", help="one launch pass then exit")
    ap.add_argument("--max-rounds", type=int, default=0, help="0 = unlimited")
    ap.add_argument("--first-wait", type=int, default=300)
    ap.add_argument("--max-wait", type=int, default=1800)
    args = ap.parse_args()

    cfg = load_oci_config(Path(args.config))
    tenancy = cfg["tenancy"]
    ssh_key = Path(args.ssh_key).expanduser()
    if not ssh_key.is_file():
        print(f"SSH public key not found: {ssh_key}", file=sys.stderr)
        return 2
    o = OCI(args.oci)
    o.log("starting CivicShield Oracle Always Free provisioner")
    ads = o.run(["iam", "availability-domain", "list", "--compartment-id", tenancy])
    ad_names = [a["name"] for a in ads]
    o.log(f"availability domains: {ad_names}")

    vcn = ensure_vcn(o, tenancy)
    ensure_igw_and_route(o, tenancy, vcn)
    subnet = ensure_subnet(o, tenancy, vcn)
    ensure_security_rules(o, vcn, args.port)
    o.log(f"network ready: subnet={subnet['id']}")

    shapes = [("VM.Standard.A1.Flex", {"ocpus": 1, "memoryInGBs": 6}),
              ("VM.Standard.A1.Flex", {"ocpus": 2, "memoryInGBs": 12}),
              ("VM.Standard.E2.1.Micro", None)]
    plan = []
    for shape, sc in shapes:
        try:
            img = find_image(o, tenancy, shape)
            plan.append((shape, sc, img))
            o.log(f"image for {shape}: {img}")
        except Exception as exc:  # noqa: BLE001
            o.log(f"skipping {shape}: {exc}")
    if args.setup_only:
        o.log("setup-only complete")
        return 0

    wait_s = max(60, args.first_wait)
    rounds = 0
    while True:
        rounds += 1
        existing = live_instance(o, tenancy, args.display_name)
        if existing:
            o.log(f"existing live instance found: {existing['id']} ({existing.get('lifecycle-state')})")
            info = wait_running_and_ip(o, existing["id"])
            o.log(f"SUCCESS instance={json.dumps(info)}")
            return 0
        for shape, sc, image_id in plan:
            for ad in ad_names:
                cmd = ["compute", "instance", "launch",
                       "--compartment-id", tenancy, "--availability-domain", ad,
                       "--display-name", args.display_name, "--shape", shape,
                       "--image-id", image_id, "--subnet-id", subnet["id"],
                       "--assign-public-ip", "true",
                       "--ssh-authorized-keys-file", str(ssh_key)]
                if sc:
                    cmd += ["--shape-config", json.dumps(sc)]
                o.log(f"launch attempt shape={shape} config={sc} ad={ad}")
                ok, data, err = o.try_launch(cmd)
                if ok:
                    iid = data.get("id")
                    o.log(f"LAUNCH ACCEPTED id={iid} shape={shape} config={sc}")
                    info = wait_running_and_ip(o, iid)
                    o.log(f"SUCCESS instance={json.dumps(info)}")
                    return 0
                low = err.lower()
                o.log(f"launch failed shape={shape}: {err[:300]}")
                if any(x in low for x in ("limitexceeded", "quotaexceeded", "notauthenticated",
                                          "notauthorized", "invalidparameter")):
                    o.log("STOP: non-retryable error (fix config/limits/credentials)")
                    (STATE_PATH.parent / "civicshield-oracle-STOP").write_text(err, encoding="utf-8")
                    return 3
                if "429" in low or "toomanyrequests" in low:
                    o.log("throttled; backing off")
                    time.sleep(min(600, wait_s))
        if args.once:
            o.log("one pass complete; no capacity this round")
            return 4
        if args.max_rounds and rounds >= args.max_rounds:
            o.log(f"reached max rounds ({args.max_rounds}); still out of capacity")
            return 4
        o.log(f"no capacity this pass; next pass in {wait_s}s")
        time.sleep(wait_s)
        wait_s = min(args.max_wait, wait_s * 2)


if __name__ == "__main__":
    raise SystemExit(main())
