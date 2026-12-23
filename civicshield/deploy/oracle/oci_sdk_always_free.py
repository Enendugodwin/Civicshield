#!/usr/bin/env python3
"""Provision CivicShield on Oracle Cloud Always Free using the OCI Python SDK.

Creates (idempotently) a VCN, Internet Gateway, default route, public subnet
and ingress rules for SSH (22) + app port (8080). Then retries launching an
Always Free-eligible instance until capacity is available:
  1) VM.Standard.A1.Flex   1 OCPU / 6 GB   (Ubuntu 24.04 arm64)
  2) VM.Standard.A1.Flex   2 OCPU / 12 GB  (Ubuntu 24.04 arm64)
  3) VM.Standard.E2.1.Micro               (Ubuntu 24.04 x86_64)

Requires: pip install oci, and ~/.oci/config (API key with Compute+Network perms).
Usage: python deploy/oracle/oci_sdk_always_free.py --ssh-key ~/.ssh/oracle_civicshield.pub
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import oci
from oci.exceptions import ServiceError

VCN_NAME = "civicshield-vcn"
SUBNET_NAME = "civicshield-subnet"
IGW_NAME = "civicshield-igw"
VCN_CIDR = "10.0.0.0/16"
SUBNET_CIDR = "10.0.0.0/24"
STATE_PATH = Path.home() / ".oci" / "civicshield-instance.json"
LOG_PATH = Path.home() / ".oci" / "civicshield-oracle.log"


def log(msg: str) -> None:
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}"
    print(line, flush=True)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def make_clients(cfg: dict):
    retry = oci.retry.NoneRetryStrategy()
    identity = oci.identity.IdentityClient(cfg, retry_strategy=retry)
    network = oci.core.VirtualNetworkClient(cfg, retry_strategy=retry)
    compute = oci.core.ComputeClient(cfg, retry_strategy=retry)
    return identity, network, compute


def ensure_vcn(network, tenancy: str):
    vcns = network.list_vcns(tenancy).data
    vcn = next((v for v in vcns if v.display_name == VCN_NAME), None)
    if vcn is None:
        log(f"creating VCN {VCN_NAME} ({VCN_CIDR})")
        details = oci.core.models.CreateVcnDetails(
            compartment_id=tenancy, cidr_block=VCN_CIDR,
            display_name=VCN_NAME, dns_label="civicshield")
        vcn = network.create_vcn(details).data
        oci.wait_until(network, network.get_vcn(vcn.id), "lifecycle_state", "AVAILABLE", max_wait_seconds=120)
        vcn = network.get_vcn(vcn.id).data
    else:
        log(f"using existing VCN {vcn.id}")
    return vcn


def ensure_igw_route(network, tenancy: str, vcn):
    igws = network.list_internet_gateways(tenancy, vcn_id=vcn.id).data
    igw = next((x for x in igws if x.display_name == IGW_NAME), None)
    if igw is None:
        log(f"creating internet gateway {IGW_NAME}")
        igw = network.create_internet_gateway(oci.core.models.CreateInternetGatewayDetails(
            compartment_id=tenancy, vcn_id=vcn.id, is_enabled=True, display_name=IGW_NAME)).data
    rt = network.get_route_table(vcn.default_route_table_id).data
    rules = list(rt.route_rules or [])
    if not any(r.destination == "0.0.0.0/0" and r.network_entity_id == igw.id for r in rules):
        log("adding route 0.0.0.0/0 -> internet gateway")
        rules.append(oci.core.models.RouteRule(
            destination="0.0.0.0/0", destination_type="CIDR_BLOCK", network_entity_id=igw.id))
        network.update_route_table(vcn.default_route_table_id,
                                   oci.core.models.UpdateRouteTableDetails(route_rules=rules))


def ensure_subnet(network, tenancy: str, vcn):
    subnets = network.list_subnets(tenancy, vcn_id=vcn.id).data
    subnet = next((s for s in subnets if s.display_name == SUBNET_NAME), None)
    if subnet is None:
        log(f"creating public subnet {SUBNET_NAME} ({SUBNET_CIDR})")
        subnet = network.create_subnet(oci.core.models.CreateSubnetDetails(
            compartment_id=tenancy, vcn_id=vcn.id, cidr_block=SUBNET_CIDR,
            display_name=SUBNET_NAME, dns_label="civicshield")).data
        oci.wait_until(network, network.get_subnet(subnet.id), "lifecycle_state", "AVAILABLE", max_wait_seconds=120)
        subnet = network.get_subnet(subnet.id).data
    return subnet


def ensure_security_rules(network, vcn, app_port: int) -> None:
    sl = network.get_security_list(vcn.default_security_list_id).data
    ingress = list(sl.ingress_security_rules or [])

    def has(port: int) -> bool:
        for r in ingress:
            if r.source != "0.0.0.0/0" or str(r.protocol) != "6":
                continue
            tcp = r.tcp_options
            if tcp and tcp.destination_port_range and tcp.destination_port_range.min == port and tcp.destination_port_range.max == port:
                return True
        return False

    changed = False
    for port in (22, app_port):
        if not has(port):
            ingress.append(oci.core.models.IngressSecurityRule(
                source="0.0.0.0/0", protocol="6", is_stateless=False,
                tcp_options=oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(min=port, max=port)),
                description="CivicShield SSH" if port == 22 else f"CivicShield web {port}"))
            changed = True
    if changed:
        log(f"opening ingress TCP {sorted({22, app_port})} on default security list")
        network.update_security_list(vcn.default_security_list_id,
                                     oci.core.models.UpdateSecurityListDetails(
                                         ingress_security_rules=ingress,
                                         egress_security_rules=list(sl.egress_security_rules or [])))


def find_image(compute, tenancy: str, shape: str) -> str:
    images = compute.list_images(
        tenancy, operating_system="Canonical Ubuntu", operating_system_version="24.04",
        shape=shape, sort_by="TIMECREATED", sort_order="DESC").data
    if not images:
        raise RuntimeError(f"no Ubuntu 24.04 image for {shape}")
    return images[0].id


def live_instance(compute, tenancy: str, name: str):
    rows = compute.list_instances(tenancy, display_name=name).data
    for inst in rows:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def public_ip_of(network, compute, tenancy: str, instance_id: str) -> str:
    try:
        attachments = compute.list_vnic_attachments(tenancy, instance_id=instance_id).data
        for att in attachments:
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
    except Exception:
        pass
    return ""


def wait_running(network, compute, tenancy: str, instance_id: str, timeout_s: int = 900) -> dict:
    deadline = time.time() + timeout_s
    state = "UNKNOWN"
    while time.time() < deadline:
        inst = compute.get_instance(instance_id).data
        state = inst.lifecycle_state
        log(f"instance {instance_id} state={state}")
        if state == "RUNNING":
            ip = public_ip_of(network, compute, tenancy, instance_id)
            info = {"id": instance_id, "state": state, "public_ip": ip,
                    "shape": inst.shape, "display_name": inst.display_name,
                    "availability_domain": inst.availability_domain}
            STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
            STATE_PATH.write_text(json.dumps(info, indent=2), encoding="utf-8")
            return info
        if state in ("TERMINATED", "TERMINATING"):
            return {"id": instance_id, "state": state, "public_ip": ""}
        time.sleep(15)
    return {"id": instance_id, "state": state, "public_ip": ""}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(Path.home() / ".oci" / "config"))
    ap.add_argument("--ssh-key", default=str(Path.home() / ".ssh" / "oracle_civicshield.pub"))
    ap.add_argument("--display-name", default="civicshield-vps")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--setup-only", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--trial", action="store_true",
                    help="use Free Trial credits on paid-pool VM.Standard.E4.Flex (not Always Free; reclaimed when trial ends)")
    ap.add_argument("--max-rounds", type=int, default=0)
    ap.add_argument("--first-wait", type=int, default=60)
    ap.add_argument("--max-wait", type=int, default=300)
    args = ap.parse_args()

    cfg = oci.config.from_file(args.config)
    tenancy = cfg["tenancy"]
    ssh_key = Path(args.ssh_key).expanduser()
    if not ssh_key.is_file():
        print(f"SSH public key not found: {ssh_key}")
        return 2
    pubkey = ssh_key.read_text(encoding="utf-8").strip()
    identity, network, compute = make_clients(cfg)
    log("starting CivicShield Oracle Always Free provisioner (OCI SDK)")
    ads = [a.name for a in identity.list_availability_domains(tenancy).data]
    log(f"availability domains: {ads}")

    vcn = ensure_vcn(network, tenancy)
    ensure_igw_route(network, tenancy, vcn)
    subnet = ensure_subnet(network, tenancy, vcn)
    ensure_security_rules(network, vcn, args.port)
    log(f"network ready subnet={subnet.id}")

    if args.trial:
        log("TRIAL MODE: using Free Trial credits for paid-pool VM.Standard.E3.Flex 1 OCPU / 4 GB "
            "(NOT Always Free; paid resources are reclaimed when the trial ends unless upgraded)")
        shapes = [("VM.Standard.E3.Flex", {"ocpus": 1, "memory_in_gbs": 4}),
                  ("VM.Standard.E5.Flex", {"ocpus": 1, "memory_in_gbs": 4}),
                  ("VM.Standard.E4.Flex", {"ocpus": 1, "memory_in_gbs": 4})]
    else:
        shapes = [("VM.Standard.A1.Flex", {"ocpus": 1, "memory_in_gbs": 6}),
                  ("VM.Standard.E2.1.Micro", None),
                  ("VM.Standard.A1.Flex", {"ocpus": 2, "memory_in_gbs": 12})]
    plan = []
    for shape, sc in shapes:
        try:
            plan.append((shape, sc, find_image(compute, tenancy, shape)))
        except Exception as exc:  # noqa: BLE001
            log(f"skipping {shape}: {exc}")
    if args.setup_only:
        log("setup-only complete")
        return 0
    if not plan:
        log("no eligible image found; aborting")
        return 2

    wait_s = max(60, args.first_wait)
    rounds = 0
    while True:
        rounds += 1
        existing = live_instance(compute, tenancy, args.display_name)
        if existing:
            log(f"existing live instance {existing.id} state={existing.lifecycle_state}")
            info = wait_running(network, compute, tenancy, existing.id)
            log(f"SUCCESS {json.dumps(info)}")
            return 0
        # One launch attempt per pass (rotating shapes) to respect OCI launch
        # rate limits; TooManyRequests will simply extend the next backoff.
        shape, sc, image_id = plan[(rounds - 1) % len(plan)]
        for ad in ads:
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=tenancy, availability_domain=ad,
                display_name=args.display_name, shape=shape, image_id=image_id,
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet.id, assign_public_ip=True),
                metadata={"ssh_authorized_keys": pubkey})
            if sc:
                details.shape_config = oci.core.models.LaunchInstanceShapeConfigDetails(**sc)
            log(f"launch attempt shape={shape} config={sc} ad={ad} (round {rounds})")
            try:
                inst = compute.launch_instance(details).data
                log(f"LAUNCH ACCEPTED id={inst.id} shape={shape}")
                info = wait_running(network, compute, tenancy, inst.id)
                log(f"SUCCESS {json.dumps(info)}")
                return 0
            except ServiceError as exc:
                msg = f"{exc.code}: {exc.message}"
                low = msg.lower()
                log(f"launch failed shape={shape}: {msg[:300]}")
                if any(x in low for x in ("limitexceeded", "quotaexceeded", "notauthenticated",
                                          "notauthorized", "invalidparameter")):
                    log("STOP: non-retryable error (fix config/limits/credentials)")
                    (STATE_PATH.parent / "civicshield-oracle-STOP").write_text(msg, encoding="utf-8")
                    return 3
                if "toomanyrequests" in low or "429" in low:
                    wait_s = max(300, wait_s)
            except Exception as exc:  # noqa: BLE001
                log(f"launch error shape={shape}: {type(exc).__name__}: {exc}")
        if args.once:
            log("one pass complete; no capacity this round")
            return 4
        if args.max_rounds and rounds >= args.max_rounds:
            log("max rounds reached; still out of capacity")
            return 4
        log(f"no capacity this pass; next pass in {wait_s}s")
        time.sleep(wait_s)
        wait_s = min(args.max_wait, wait_s * 2)


if __name__ == "__main__":
    raise SystemExit(main())
