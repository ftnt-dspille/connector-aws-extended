# AWS EC2 (Extended) Connector

The full connector documentation is the README that ships inside the connector package:

**→ [`aws-extended/README.md`](aws-extended/README.md)**

That file is the single source of truth (it ships in the package and renders in the
FortiSOAR connector store). This root README is intentionally a thin pointer to avoid
keeping two byte-identical copies in sync.

A clone of the Fortinet **AWS EC2** connector (`aws` 3.1.2) that adds a generic boto3
passthrough and repairs the platform's numeric-string coercion, which otherwise makes
`IpProtocol: "-1"` -- and therefore a zero-egress quarantine group -- unreachable.
Installs alongside the stock connector and needs its own configuration.

## Install

Grab the `.tgz` from [Releases](../../releases) and import it from
**Content Hub → Manage → Add Connector**.

## Rebuilding against a newer vendor release

```bash
python3 build.py --from-appliance <pyfsr-alias>
python3 build.py --install <pyfsr-alias>
```

`overlay/` holds the only code that is ours: one module plus a short footer appended to
`operations.py`. No vendor function body is edited, so a new vendor release can be
re-cloned rather than re-patched.
