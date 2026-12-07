#!/usr/bin/env bash
# Collects the pod, database, event, and Helm diagnostics for a direct-upgrade failure.
set -u

namespace=${1:-direct-upgrade}
kubectl get pods -n "$namespace" -o wide || true
kubectl describe pods -n "$namespace" || true
kubectl logs -n "$namespace" -l app.kubernetes.io/name=status-list-server --tail=150 || true
kubectl logs -n "$namespace" -l app.kubernetes.io/name=status-list-server --previous --tail=150 || true
kubectl logs -n "$namespace" -l app.kubernetes.io/name=status-list-server -c wait-for-db --tail=150 || true
kubectl logs -n "$namespace" -l app.kubernetes.io/name=status-list-server -c wait-for-postgres --tail=150 || true
kubectl logs -n "$namespace" -l app.kubernetes.io/name=postgres --tail=150 || true
kubectl get events -n "$namespace" --sort-by=.lastTimestamp || true
helm history statuslist -n "$namespace" || true
