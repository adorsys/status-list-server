"""Validate the Collector configs and ingress policy rendered by Helm."""

from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

import yaml


def render(chart, release, namespace, args):
    rendered = subprocess.check_output(
        ["helm", "template", release, chart, "--namespace", namespace, *args],
        text=True,
    )
    return [doc for doc in yaml.safe_load_all(rendered) if isinstance(doc, dict)]


def resource(documents, kind, suffix):
    return next(
        doc for doc in documents
        if doc["kind"] == kind and doc["metadata"]["name"].endswith(suffix)
    )


def check_portal_ingress(documents):
    server = resource(documents, "NetworkPolicy", "-network-policy")
    collector = resource(documents, "NetworkPolicy", "-opentelemetry-collector")
    assert collector["metadata"]["namespace"] == server["metadata"]["namespace"]
    portal = next(
        peer for rule in server["spec"]["ingress"]
        if {"port": 8002, "protocol": "TCP"} in rule.get("ports", [])
        for peer in rule.get("from", [])
        if peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/name")
        == "status-list-portal"
    )
    assert portal["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "status-list-portal"
    server_labels = server["spec"]["podSelector"]["matchLabels"]
    server_peer = {"podSelector": {"matchLabels": {
        key: server_labels[key] for key in ("app.kubernetes.io/name", "app.kubernetes.io/instance")
    }}}
    prometheus = {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
        "podSelector": {"matchLabels": {
            "operator.prometheus.io/name": "kube-prometheus-stack-prometheus",
        }},
    }
    expected = [server_peer, portal, prometheus]
    rules = collector["spec"]["ingress"]
    assert len(rules) == 1, "collector must have one ingress rule for its allowed peers"
    peers = rules[0].get("from", [])
    assert len(peers) == len(expected) and all(peer in peers for peer in expected), (
        f"collector ingress peers must be exactly the server, portal, and Prometheus peers: {peers}"
    )
    for port in (4317, 4318):
        assert {"port": port, "protocol": "TCP"} in rules[0].get("ports", []), (
            f"collector must admit OTLP on TCP {port}"
        )


def validate_config(documents, image, config_path):
    config_map = resource(documents, "ConfigMap", "-opentelemetry-collector")
    data = config_map["data"]
    config_path.write_text(data.get("relay") or data["config.yaml"])
    print(f"Validating {config_path.name}", flush=True)
    subprocess.run([
        "docker", "run", "--rm",
        "-v", f"{config_path}:/etc/otelcol/config.yaml:ro",
        image, "validate", "--config", "/etc/otelcol/config.yaml",
    ], check=True)


def main(chart, image):
    base = render(chart, "statuslist", "statuslist", [
        "--set-string", "statuslist.env.APP_MANAGEMENT_AUTH__AUDIENCES=https://helm-ci.invalid/api/v1",
        "--set", "statuslist.issuerRegistry.volume.configMap.name=helm-ci-issuers",
        "--set-string", "statuslist.env.APP_RATE_LIMIT__TRUSTED_PROXIES=10.244.0.0/16",
        "--set-string", "statuslist.env.APP_DATABASE__PORT=5432",
    ])
    deploy = yaml.safe_load(Path(".github/workflows/deploy.yml").read_text())
    release = deploy["env"]
    args = shlex.split(deploy["jobs"]["deploy"]["env"]["HELM_VALUES_ARGS"])
    portal = render(chart, release["HELM_RELEASE_NAME"], release["HELM_NAMESPACE"], [
        *args, "-f", "deploy/helm/chart/values-portal-telemetry.yaml",
    ])
    check_portal_ingress(portal)

    with tempfile.TemporaryDirectory(prefix="helm-collector-") as work:
        validate_config(base, image, Path(work) / "helm-otel-collector.yaml")
        validate_config(portal, image, Path(work) / "helm-otel-collector-portal.yaml")


if __name__ == "__main__":
    main(*sys.argv[1:])
