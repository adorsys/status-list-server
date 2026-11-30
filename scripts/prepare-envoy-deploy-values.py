#!/usr/bin/env python3
"""Append the selected edge overlays to the production Helm values list."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True, choices=("nginx", "overlap", "envoy"))
    parser.add_argument("--trusted-proxies", required=True)
    parser.add_argument("--portal-hostname", default="")
    parser.add_argument("--site-values", required=True, type=Path)
    parser.add_argument("--github-env", required=True, type=Path)
    args = parser.parse_args()

    values_args = os.environ["HELM_VALUES_ARGS"].strip()
    if not values_args:
        parser.error("HELM_VALUES_ARGS is empty")

    site_env = {}
    if args.portal_hostname:
        labels = args.portal_hostname.split(".")
        if len(args.portal_hostname) > 253 or len(labels) < 2 or any(
            len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in labels
        ):
            parser.error("PORTAL_HOSTNAME must be a DNS hostname without a scheme or path")
        site_env["APP_SERVER__LINKS__PORTAL"] = f"https://{args.portal_hostname}"

    if args.mode != "nginx":
        cidrs = [part.strip() for part in args.trusted_proxies.split(",")]
        if not cidrs or any(not part for part in cidrs):
            parser.error("STATUSLIST_GATEWAY_TRUSTED_PROXY_CIDRS requires comma-separated CIDRs")
        try:
            cidrs = [str(ipaddress.ip_network(part, strict=True)) for part in cidrs]
        except ValueError as exc:
            parser.error(f"invalid trusted proxy CIDR: {exc}")

        site_env["APP_RATE_LIMIT__TRUSTED_PROXIES"] = ",".join(cidrs)
        values_args += "\n-f deploy/helm/chart/values-envoy-gateway.yaml"
        if args.mode == "overlap":
            values_args += "\n-f deploy/helm/chart/values-envoy-gateway-overlap.yaml"

    if site_env:
        args.site_values.write_text(
            "statuslist:\n  env:\n"
            + "".join(f"    {name}: {json.dumps(value)}\n" for name, value in site_env.items())
        )
        values_args += f"\n-f {args.site_values}"

    # The preflight template and Helm upgrade read this same job-wide value.
    with args.github_env.open("a") as github_env:
        github_env.write(f"HELM_VALUES_ARGS<<STATUSLIST_VALUES_END\n{values_args}\nSTATUSLIST_VALUES_END\n")


if __name__ == "__main__":
    main()
