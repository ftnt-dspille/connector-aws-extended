"""
End-to-end proof for the use-case playbook collection "Sample - AWS EC2 (Extended) - <version>".

Runs the playbooks on a live FortiSOAR whose connector configuration points at an AWS account,
then checks each run's summary against what AWS reports directly (the same boto3 calls the
playbook makes, run from the connector and recounted here).

Read-only by design. The one write playbook (Inventory and Tag Instance Owner) stops at an
approval form, so this harness proves only its two no-write branches: an instance that is
not returned, and an instance that already carries the owner tag. Nothing is created, changed
or deleted in AWS.

Usage:
    python tests/live/use_cases_e2e.py --fsr-alias <pyfsr registry alias> \
        --instance-id <running or stopped instance id> [--config "Lab AWS EC2 Extended"] \
        [--only "Instance Health Triage,..."]
"""
import argparse
import json
import sys
import time
import warnings

warnings.filterwarnings("ignore")
from pyfsr.instances import InstanceRegistry  # noqa: E402

COLLECTION_PREFIX = "Sample - AWS EC2 (Extended)"
CONNECTOR = "aws-extended"
ALLOWED_PORTS = {80, 443}
MISSING_INSTANCE = "i-00000000000000000"   # well-formed, never assigned by AWS


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def text_of(steps):
    out = []
    for s in steps.values():
        res = s.get("result") if isinstance(s, dict) else None
        if isinstance(res, dict) and isinstance(res.get("summary"), str):
            out.append(res["summary"])
    return "\n".join(out)


class Ctx:
    def __init__(self, a, fsr):
        self.a, self.fsr = a, fsr
        self.uuids = {}

    def op(self, opname, **params):
        return self.fsr.connectors.execute(CONNECTOR, opname, config=self.a.config, params=params).data

    def run(self, name, **env):
        self.fsr.system_settings.set_playbook_debug_logging(True)
        r = self.fsr.playbooks.run_and_wait(playbook_uuid=self.uuids[name], env=env, timeout=self.a.timeout)
        e = self.fsr.playbooks.run_env(r.pk)
        steps = {k: {"status": v.status, "result": v.result} for k, v in (e.steps or {}).items()}
        return r, steps


def run_ok_or_expected_error(r, steps, expected_error_steps=()):
    if r.status == "finished":
        return
    failed = [k for k, v in steps.items() if "error" in str(v.get("status", "")).lower()]
    check(r.status == "finished with error" and failed and all(f in expected_error_steps for f in failed),
          f"run {r.pk} ended {r.status}; failed steps {failed}")


def exposed_rules(groups):
    """Recount, in Python, the IPv4 0.0.0.0/0 rules outside ports 80 and 443 (the playbook's rule)."""
    found = []
    for g in groups:
        for p in g.get("IpPermissions", []):
            if not any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", [])):
                continue
            proto = str(p.get("IpProtocol"))
            web = proto in ("tcp", "udp", "6", "17") and p.get("FromPort") in ALLOWED_PORTS \
                and p.get("ToPort") in ALLOWED_PORTS
            if not web:
                found.append((g["GroupId"], proto))
    return found


# ---------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------

def c_triage(c):
    name = "Instance Health Triage"
    r, s = c.run(name, instance_id=c.a.instance_id)
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Get Status Checks",))
    inst = c.op("describe_instance", instance_id=c.a.instance_id)["Reservations"][0]["Instances"][0]
    state = inst["State"]["Name"]
    if state == "running":
        check(("reports both status checks as ok" in t) or ("reports a problem" in t)
              or ("no status record yet" in t), f"running instance, summary: {t[:300]}")
        return f"running; summary: " + t.splitlines()[0][:140]
    check(f"is {state}, not running" in t, f"state {state} not in summary: {t[:300]}")
    return f"state {state}: non-running branch taken, no status call"


def c_triage_missing(c):
    name = "Instance Health Triage"
    r, s = c.run(name, instance_id=MISSING_INSTANCE)
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Describe Instance",))
    check(f"{MISSING_INSTANCE} was not returned by AWS" in t, f"missing-instance branch not taken: {t[:300]}")
    return "unknown instance id reported, nothing changed"


def c_inventory_tag_missing(c):
    name = "Inventory and Tag Instance Owner"
    r, s = c.run(name, instance_id=MISSING_INSTANCE, owner_tag_key="", owner_tag_value="sample-team")
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Describe Instance",))
    check("was not returned by AWS" in t and "No tag was written" in t, f"summary: {t[:300]}")
    return "unknown instance: no tag written"


def c_inventory_already_tagged(c):
    name = "Inventory and Tag Instance Owner"
    inst = c.op("describe_instance", instance_id=c.a.instance_id)["Reservations"][0]["Instances"][0]
    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    if "Owner" not in tags:
        return "skipped: instance has no Owner tag, and this harness never writes tags"
    r, s = c.run(name, instance_id=c.a.instance_id, owner_tag_key="Owner", owner_tag_value=tags["Owner"])
    t = text_of(s)
    run_ok_or_expected_error(r, s)
    check("already has Owner=" in t and "No change" in t, f"summary: {t[:300]}")
    return "owner tag already set: no approval asked, no change"


def c_sg_scan(c):
    name = "Security Group Exposure Check"
    r, s = c.run(name)
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Scan Groups",))
    groups = c.op("generic_action", service="ec2", api_action="describe_security_groups",
                  paginate=True, read_only=True)["SecurityGroups"]
    expect = exposed_rules(groups)
    if expect:
        check(f"{len(groups)} group(s) reviewed, {len(expect)} IPv4 world-open rule(s)" in t,
              f"expected {len(expect)} exposures out of {len(groups)} groups: {t[:300]}")
        for gid, _ in expect:
            check(gid in t, f"group {gid} exposed in AWS but not listed")
        return f"{len(expect)} exposure(s) in {len(groups)} groups, all listed"
    check("No IPv4 0.0.0.0/0 rule outside ports 80 and 443" in t, f"expected clean scan: {t[:300]}")
    return f"clean scan of {len(groups)} groups"


CASES = [
    ("Instance Health Triage", c_triage),
    ("Instance Health Triage (unknown instance)", c_triage_missing),
    ("Inventory and Tag Instance Owner (unknown instance)", c_inventory_tag_missing),
    ("Inventory and Tag Instance Owner (already tagged)", c_inventory_already_tagged),
    ("Security Group Exposure Check", c_sg_scan),
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--instance-id", required=True)
    p.add_argument("--config", default="Lab AWS EC2 Extended")
    p.add_argument("--only")
    p.add_argument("--timeout", type=int, default=240)
    a = p.parse_args()
    fsr = InstanceRegistry.load().client(a.fsr_alias)
    c = Ctx(a, fsr)
    cols = fsr.get("/api/3/workflow_collections", params={"name$like": f"{COLLECTION_PREFIX}%", "$limit": 10})
    newest = sorted(cols["hydra:member"], key=lambda x: x["name"])
    check(newest, "sample collection not installed")
    wfs = fsr.get("/api/3/workflows", params={"collection": newest[-1]["@id"], "$limit": 100,
                                              "$export": "false", "$fields": "name,uuid"})
    c.uuids = {w["name"]: w["uuid"] for w in wfs["hydra:member"]}
    print(f"collection {newest[-1]['name']}: {len(c.uuids)} playbooks", flush=True)
    only = {x.strip() for x in a.only.split(",")} if a.only else None
    results = []
    for name, fn in CASES:
        key = name.split(" (")[0]
        if only and name not in only and key not in only:
            continue
        t0 = time.time()
        try:
            ev = fn(c)
            results.append((name, "PASS", f"{ev} [{time.time() - t0:.0f}s]"))
        except Exception as e:  # noqa: BLE001
            results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:500]))
        print(f"{results[-1][1]:<5} {name}: {results[-1][2]}", flush=True)
    fsr.system_settings.set_playbook_debug_logging(False)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
