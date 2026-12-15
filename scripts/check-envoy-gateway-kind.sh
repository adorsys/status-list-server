#!/usr/bin/env bash
# Checks the chart's Gateway API mode in a throwaway kind cluster.
# IMAGE=repo:tag skips the image build; KEEP_CLUSTER=1 keeps the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."

EG_VERSION="${EG_VERSION:-v1.10.0}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0}"
CURL_IMAGE="${CURL_IMAGE:-curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40}"
PORTAL_IMAGE="${PORTAL_IMAGE:-nginx:1.29.5-alpine@sha256:1eff5a5f3fcf8431a0abb7eddf5471fec24e5e1905a2581aeacdb07a4479b92b}"
CLUSTER="${CLUSTER:-statuslist-edge}"
IMAGE="${IMAGE:-}"
KEEP_CLUSTER="${KEEP_CLUSTER:-}"
NAMESPACE=statuslist
RELEASE=statuslist
NAME="$RELEASE-status-list-server"
HOST=statuslist.kind.test
WORK=$(mktemp -d)
# Stops Git Bash rewriting pod paths; native tools get Windows paths instead.
if command -v cygpath >/dev/null 2>&1; then
  WORK=$(cygpath -m "$WORK")
  export MSYS_NO_PATHCONV=1
fi
export KUBECONFIG="$WORK/kubeconfig"
FAILURES=0
PORT_FORWARD=""

pass() { printf 'PASS %s\n' "$*"; }
fail() {
  printf 'FAIL %s\n' "$*"
  FAILURES=$((FAILURES + 1))
}

cleanup() {
  if [ -n "$PORT_FORWARD" ]; then kill "$PORT_FORWARD" 2>/dev/null || true; fi
  if [ -n "$KEEP_CLUSTER" ]; then
    printf 'kept cluster %s; export KUBECONFIG=%s\n' "$CLUSTER" "$KUBECONFIG"
  else
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

until_equals() {
  local expected="$1"
  shift
  for _ in $(seq 90); do
    if [ "$("$@" 2>/dev/null)" = "$expected" ]; then return 0; fi
    sleep 2
  done
  printf 'timed out waiting for %s from: %s\n' "$expected" "$*" >&2
  return 1
}

status_of() {
  kubectl exec "$1" -- curl -sk -o /dev/null -w '%{http_code}' --resolve "$HOST:443:$ENVOY_IP" "https://$HOST$2"
}

request() {
  local pod="$1" method="$2" path="$3"
  shift 3
  kubectl exec "$pod" -- curl -sk -X "$method" -w ' %{http_code}' --resolve "$HOST:443:$ENVOY_IP" "$@" \
    "https://$HOST$path" | tr -d '\r'
}

# Responses stay in the pod's /tmp/out as <round>-<request>.
send() {
  local pod="$1" rounds="$2" count="$3" path="$4"
  shift 4
  kubectl exec -i "$pod" -- sh -s "$HOST" "$ENVOY_IP" "$rounds" "$count" "$path" "$@" <<'SH'
set -eu
host=$1 ip=$2 rounds=$3 count=$4 path=$5
shift 5
rm -rf /tmp/out
mkdir -p /tmp/out
round=1
while [ "$round" -le "$rounds" ]; do
  : > /tmp/requests
  i=1
  while [ "$i" -le "$count" ]; do
    printf 'url = "https://%s%s"\noutput = "/tmp/out/%03d-%04d"\n' "$host" "$path" "$round" "$i" >> /tmp/requests
    i=$((i + 1))
  done
  curl -sk -i --resolve "$host:443:$ip" "$@" --config /tmp/requests || true
  round=$((round + 1))
  if [ "$round" -le "$rounds" ]; then sleep 1; fi
done
for response in /tmp/out/*; do
  head -n 1 "$response" | cut -d ' ' -f 2
done
SH
}

spoofed_burst() {
  kubectl exec -i "$1" -- sh -s "$HOST" "$ENVOY_IP" "$2" <<'SH'
set -eu
host=$1 ip=$2 count=$3
rm -rf /tmp/spoof
mkdir -p /tmp/spoof
for group in 1 2 3 4 5; do
  config="/tmp/spoof/requests-$group"
  i=1
  while [ "$i" -le "$count" ]; do
    printf 'url = "https://%s/api/v1/status-lists/kind-spoof"\noutput = "/tmp/spoof/%d-%03d.response"\n' \
      "$host" "$group" "$i" >> "$config"
    i=$((i + 1))
  done
  curl -sk -i --parallel --parallel-max 50 --resolve "$host:443:$ip" \
    -H "X-Forwarded-For: 198.18.0.$group" --config "$config" >/dev/null 2>&1 || true &
done
wait
for response in /tmp/spoof/*.response; do
  head -n 1 "$response" | cut -d ' ' -f 2
done
SH
}

spoofed_server_requests() {
  kubectl exec -i "$1" -- sh -s "$HOST" "$ENVOY_IP" <<'SH'
set -eu
host=$1 ip=$2
for i in $(seq 11); do
  code=$(curl -sk -o /tmp/server-spoof-response -w '%{http_code}' --resolve "$host:443:$ip" \
    -H 'Authorization: Bearer not-a-jwt' -H "X-Forwarded-For: 198.18.0.$i" \
    "https://$host/api/v1/credentials")
  if [ "$code" = 429 ] && grep -q 'Too many failed authentications from this address' /tmp/server-spoof-response; then
    printf '429-server\n'
  else
    printf '%s\n' "$code"
  fi
  sleep 0.2
done
SH
}

response_of() { kubectl exec "$1" -- cat "/tmp/out/$2" | tr -d '\r'; }

first_with_status() {
  kubectl exec "$1" -- sh -c "grep -l '^HTTP/[0-9.]* $2' /tmp/out/* | head -n 1 | xargs cat" | tr -d '\r'
}

header() {
  awk -v name="$1" 'NR > 1 && $0 == "" { exit }
    NR > 1 { split($0, field, ": "); if (tolower(field[1]) == name) print substr($0, length(field[1]) + 3) }'
}

body() { awk 'found { print } $0 == "" { found = 1 }'; }

direct() {
  local count="$1" path="$2" i
  shift 2
  rm -rf "$WORK/direct"
  mkdir -p "$WORK/direct"
  for i in $(seq "$count"); do
    printf 'url = "http://127.0.0.1:18001%s"\noutput = "%s/direct/%04d"\n' "$path" "$WORK" "$i"
  done >"$WORK/direct.curl"
  curl -s -i "$@" --config "$WORK/direct.curl" || true
  for i in $(seq "$count"); do
    head -n 1 "$WORK/direct/$(printf '%04d' "$i")" 2>/dev/null | cut -d ' ' -f 2 || true
  done
}

close_to() {
  case "$1:$2" in *[!0-9:]* | :* | *:) return 1 ;; esac
  [ "$1" -ge $(($2 - 2)) ] && [ "$1" -le $(($2 + 2)) ]
}

status_list_requests() {
  curl -s http://127.0.0.1:18002/metrics | awk '
    index($0, "http_server_requests_total{") == 1 && index($0, "listener=\"public\"") &&
      index($0, "status-lists/{list_id}\"") { sum += $NF }
    END { print sum + 0 }'
}

cat > "$WORK/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
YAML
kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" --config "$WORK/kind.yaml" \
  --kubeconfig "$KUBECONFIG" --wait 120s

if [ -z "$IMAGE" ]; then
  IMAGE=status-list-server:kind-check
  docker build --build-arg FEATURES=postgres,redis --tag "$IMAGE" .
fi
kind load docker-image "$IMAGE" --name "$CLUSTER"

# Local limits only; the rate limit service needs a Redis.
helm install eg oci://docker.io/envoyproxy/gateway-helm --version "$EG_VERSION" \
  --namespace envoy-gateway-system --create-namespace \
  -f deploy/helm/envoy-gateway.yaml --set config.envoyGateway.rateLimit=null --wait --timeout 5m

(cd "$WORK" && openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST,DNS:portal.kind.test" \
  -keyout tls.key -out tls.crt 2>/dev/null)
kubectl --namespace envoy-gateway-system create secret tls statuslist-tls \
  --cert "$WORK/tls.crt" --key "$WORK/tls.key"
kubectl create namespace "$NAMESPACE"
kubectl create namespace status-list-portal
sed -e 's/statuslist.eudi-adorsys.com/statuslist.kind.test/g' \
  -e 's/statuslist-portal.eudi-adorsys.com/portal.kind.test/g' \
  deploy/helm/envoy-gateway-platform.yaml | kubectl apply -f -
kubectl --namespace status-list-portal run portal-route-check --image="$PORTAL_IMAGE" \
  --restart=Never
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Service
metadata:
  name: portal-route-check
  namespace: status-list-portal
spec:
  selector:
    run: portal-route-check
  ports:
    - port: 8080
      targetPort: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: portal-route-check
  namespace: status-list-portal
spec:
  parentRefs:
    - name: statuslist
      namespace: envoy-gateway-system
      sectionName: portal-https
  hostnames:
    - portal.kind.test
  rules:
    - backendRefs:
        - name: portal-route-check
          port: 8080
YAML
if ! kubectl --namespace status-list-portal wait pod/portal-route-check --for condition=Ready --timeout 120s; then
  kubectl --namespace status-list-portal logs pod/portal-route-check || true
  exit 1
fi
until_equals True kubectl --namespace status-list-portal get httproute/portal-route-check \
  -o 'jsonpath={.status.parents[0].conditions[?(@.type=="Accepted")].status}'
until_equals True kubectl --namespace status-list-portal get httproute/portal-route-check \
  -o 'jsonpath={.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}'
kubectl create namespace unrelated
kubectl --namespace unrelated apply -f - <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: rejected-portal-route
spec:
  parentRefs:
    - name: statuslist
      namespace: envoy-gateway-system
      sectionName: portal-https
  hostnames:
    - portal.kind.test
  rules:
    - backendRefs:
        - name: unreachable
          port: 8080
YAML
until_equals False kubectl --namespace unrelated get httproute/rejected-portal-route \
  -o 'jsonpath={.status.parents[0].conditions[?(@.type=="Accepted")].status}'

if ! ls deploy/helm/chart/charts/*.tgz >/dev/null 2>&1; then
  helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts >/dev/null
  helm dependency build deploy/helm/chart >/dev/null
fi
helm install "$RELEASE" deploy/helm/chart --namespace "$NAMESPACE" \
  -f deploy/helm/chart/values-envoy-gateway.yaml -f scripts/testdata/envoy-gateway-kind.yaml \
  --set-file 'statuslist.fallbackSecret.stringData.statuslist\.crt=test_data/certs/dev.crt' \
  --set-file 'statuslist.fallbackSecret.stringData.statuslist\.key=test_data/certs/dev.key' \
  --set statuslist.image.repository="${IMAGE%:*}" --set statuslist.image.tag="${IMAGE##*:}" \
  --wait --timeout 10m

kubectl --namespace envoy-gateway-system wait deployment --for condition=Available --timeout 180s \
  --selector gateway.envoyproxy.io/owning-gateway-name=statuslist
proxy_nodes=$(kubectl --namespace envoy-gateway-system get pod \
  --selector gateway.envoyproxy.io/owning-gateway-name=statuslist \
  -o 'jsonpath={range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l | tr -d ' ')
if [ "$proxy_nodes" -eq 2 ]; then
  pass "two Envoy proxies run on separate nodes"
else
  fail "Envoy proxies run on $proxy_nodes distinct nodes instead of two"
fi
for route in "$NAME-route" "$NAME-management-route"; do
  until_equals True kubectl --namespace "$NAMESPACE" get "httproute/$route" \
    -o 'jsonpath={.status.parents[0].conditions[?(@.type=="Accepted")].status}'
  until_equals True kubectl --namespace "$NAMESPACE" get "backendtrafficpolicy/$route" \
    -o 'jsonpath={.status.ancestors[0].conditions[?(@.type=="Accepted")].status}'
done

kubectl create configmap gateway-ca --from-file=ca.crt="$WORK/tls.crt"
for client in client-a client-b client-d; do
  kubectl run "$client" --image "$CURL_IMAGE" --restart Never --command -- sleep 3600 >/dev/null
done
kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: client-c
spec:
  restartPolicy: Never
  containers:
    - name: curl
      image: $CURL_IMAGE
      imagePullPolicy: IfNotPresent
      command: ["sleep", "3600"]
      volumeMounts:
        - name: gateway-ca
          mountPath: /etc/gateway-ca
          readOnly: true
  volumes:
    - name: gateway-ca
      configMap:
        name: gateway-ca
        items:
          - key: ca.crt
            path: ca.crt
YAML
kubectl wait pod/client-a pod/client-b pod/client-c pod/client-d --for condition=Ready --timeout 120s >/dev/null
ENVOY_IP=$(kubectl --namespace envoy-gateway-system get service \
  --selector gateway.envoyproxy.io/owning-gateway-name=statuslist -o 'jsonpath={.items[0].spec.clusterIP}')
portal_body=$(kubectl exec client-c -- curl -fsS --cacert /etc/gateway-ca/ca.crt \
  --resolve "portal.kind.test:443:$ENVOY_IP" https://portal.kind.test/)
portal_headers=$(kubectl exec client-c -- curl -fsSI --cacert /etc/gateway-ca/ca.crt \
  --resolve "portal.kind.test:443:$ENVOY_IP" https://portal.kind.test/ | tr -d '\r')
server_headers=$(kubectl exec client-c -- curl -fsS -D - -o /dev/null --cacert /etc/gateway-ca/ca.crt \
  --resolve "$HOST:443:$ENVOY_IP" "https://$HOST/" | tr -d '\r')
if [[ "$portal_body" == *"Welcome to nginx!"* ]] &&
  printf '%s\n' "$portal_headers" | grep -qi '^strict-transport-security: max-age=15724800; includeSubDomains$' &&
  printf '%s\n' "$server_headers" | grep -qi '^strict-transport-security: max-age=15724800; includeSubDomains$'; then
  pass "both hostnames retain HSTS over verified HTTPS and the unrelated namespace is rejected"
else
  fail "HTTPS response or HSTS header: $portal_body $portal_headers $server_headers"
fi
until_equals 200 status_of client-a /
until_equals 401 status_of client-a /api/v1/credentials

kubectl --namespace "$NAMESPACE" port-forward "service/$NAME-internal-service" 18001:8001 18002:8002 >/dev/null 2>&1 &
PORT_FORWARD=$!
until_equals 200 curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18002/health/ready

printf '== edge limit: client-a floods the public route while client-b reads\n'
before=$(status_list_requests)
send client-a 5 300 /api/v1/status-lists/kind-check --parallel --parallel-max 50 >"$WORK/a.codes" &
flood=$!
sleep 1
send client-b 1 5 / --rate 1/s >"$WORK/b.codes"
wait "$flood"
after=$(status_list_requests)
total=$(wc -l <"$WORK/a.codes" | tr -d ' ')
limited=$(grep -c '^429$' "$WORK/a.codes" || true)
reached=$(grep -c '^404$' "$WORK/a.codes" || true)
other=$((total - limited - reached))
if [ "$total" -eq 1500 ] && [ "$limited" -gt 0 ] && [ "$other" -eq 0 ]; then
  pass "client-a got $limited edge 429s and $reached server 404s out of 1500"
else
  fail "client-a: $total responses, $limited 429, $reached 404, $other other"
fi
if [ "$(sort -u "$WORK/b.codes")" = "200" ] && [ "$(wc -l <"$WORK/b.codes" | tr -d ' ')" -eq 5 ]; then
  pass "client-b was not limited while client-a was"
else
  fail "client-b got: $(tr '\n' ' ' <"$WORK/b.codes")"
fi
if [ "$reached" -gt 0 ] && [ "$((after - before))" -eq "$reached" ]; then
  pass "the server counted exactly the $reached requests Envoy let through"
else
  fail "the server counted $((after - before)) status-list requests, Envoy let $reached through"
fi

edge=$(first_with_status client-a 429)
expected=$(kubectl --namespace "$NAMESPACE" get "backendtrafficpolicy/$NAME-route" \
  -o 'jsonpath={.spec.responseOverride[0].response.body.inline}')
if [ -z "$expected" ]; then
  fail "the policy has no inline 429 body to compare the edge 429 with"
elif [ "$(printf '%s\n' "$edge" | body)" = "$expected" ] &&
  [ "$(printf '%s\n' "$edge" | header content-type)" = "application/json" ] &&
  [ "$(printf '%s\n' "$edge" | header retry-after)" = "1" ] &&
  [ "$(printf '%s\n' "$edge" | header cache-control)" = "no-store, max-age=0" ]; then
  pass "the edge 429 carries the policy's JSON body, Retry-After: 1 and Cache-Control"
else
  fail "edge 429 differs from the policy: $edge"
fi
forwarded=$(first_with_status client-a 404)
if [ -z "$edge" ] || [ -z "$forwarded" ]; then
  fail "no edge 429 or forwarded 404 to inspect for X-RateLimit headers"
elif printf '%s\n%s\n' "$edge" "$forwarded" | grep -qi '^x-ratelimit'; then
  fail "Envoy added X-RateLimit headers"
else
  pass "no X-RateLimit headers on edge 429s or forwarded responses"
fi

printf '== forged forwarding headers cannot split the edge bucket\n'
public_limit=$(kubectl --namespace "$NAMESPACE" get "backendtrafficpolicy/$NAME-route" \
  -o 'jsonpath={.spec.rateLimit.local.rules[0].limit.requests}')
spoofed_per_group=$((public_limit > 1 ? public_limit - 1 : 1))
spoofed_codes=$(spoofed_burst client-d "$spoofed_per_group")
spoofed_total=$(printf '%s\n' "$spoofed_codes" | wc -l | tr -d ' ')
spoofed_limited=$(printf '%s\n' "$spoofed_codes" | grep -c '^429$' || true)
spoofed_forwarded=$(printf '%s\n' "$spoofed_codes" | grep -c '^404$' || true)
if [ "$spoofed_total" -eq "$((5 * spoofed_per_group))" ] && [ "$spoofed_limited" -gt 0 ] &&
  [ "$spoofed_forwarded" -gt 0 ] &&
  [ "$((spoofed_limited + spoofed_forwarded))" -eq "$spoofed_total" ]; then
  pass "five forged addresses still shared client-d's edge limit ($spoofed_limited of $spoofed_total rejected)"
else
  fail "forged forwarding headers: $spoofed_total responses, $spoofed_limited edge 429s, $spoofed_forwarded server 404s"
fi

printf '== forged forwarding headers cannot split the server bucket\n'
server_codes=$(spoofed_server_requests client-d)
server_limited=$(printf '%s\n' "$server_codes" | grep -c '^429-server$' || true)
server_unauthorized=$(printf '%s\n' "$server_codes" | grep -c '^401$' || true)
if [ "$server_limited" -gt 0 ] && [ "$((server_limited + server_unauthorized))" -eq 11 ]; then
  pass "the server limited forged requests from one peer ($server_limited of 11 rejected)"
else
  fail "forged server requests: $server_limited limited, $server_unauthorized unauthorized: $server_codes"
fi

printf '== routing on the shared host\n'
expect() {
  local what="$1" status="$2" error="$3" out
  shift 3
  out=$(request client-c "$@")
  if [ "${out##* }" = "$status" ] && { [ -z "$error" ] || printf '%s' "$out" | grep -q "\"error\":\"$error\""; }; then
    pass "$what (${out##* })"
  else
    fail "$what: expected $status $error, got: $out"
  fi
}
expect "a status write reaches the management listener" 401 missing_token \
  PUT /api/v1/status-lists/kind-route/statuses -H 'Content-Type: application/json' --data '{}'
expect "credentials reach the management listener" 401 missing_token GET /api/v1/credentials
expect "status-list reads stay on the public listener" 404 status_list_not_found \
  GET /api/v1/status-lists/kind-route
expect "readiness is not routed" 404 "" GET /health/ready
expect "the admin API is not routed" 404 "" GET /admin/v1/issuers

printf '== server 429s pass through\n'
codes=$(send client-b 1 11 /api/v1/credentials --rate 5/s -H 'Authorization: Bearer not-a-jwt' | tr '\n' ' ')
via=$(response_of client-b 001-0011)
direct_codes=$(direct 11 /api/v1/credentials --rate 5/s -H 'Authorization: Bearer not-a-jwt' | tr '\n' ' ')
direct=$(tr -d '\r' 2>/dev/null <"$WORK/direct/0011" || true)
via_retry=$(printf '%s\n' "$via" | header retry-after)
direct_retry=$(printf '%s\n' "$direct" | header retry-after)
if [ "$codes" = "$direct_codes" ] && [ "$(printf '%s' "$codes" | awk '{ print $NF }')" = 429 ] &&
  [ "$(printf '%s\n' "$via" | body)" = "$(printf '%s\n' "$direct" | body)" ] &&
  [ "$(printf '%s\n' "$via" | header content-type)" = "$(printf '%s\n' "$direct" | header content-type)" ] &&
  [ "$(printf '%s\n' "$via" | header cache-control)" = "$(printf '%s\n' "$direct" | header cache-control)" ] &&
  close_to "$via_retry" "$direct_retry" &&
  ! printf '%s\n' "$via" | grep -qi '^x-ratelimit'; then
  pass "the server's 429 through Envoy matches a direct one (Retry-After $via_retry, direct $direct_retry)"
else
  fail "server 429 pass-through: through Envoy [$codes] $via; direct [$direct_codes] $direct"
fi

printf '== network policy\n'
POD_IP=$(kubectl --namespace "$NAMESPACE" get pod -o 'jsonpath={.items[0].status.podIP}' \
  --selector "app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/name=status-list-server")
if [ -z "$POD_IP" ]; then
  fail "no server pod address to probe"
fi
for port in 8000 8001 8002; do
  [ -n "$POD_IP" ] || break
  code=0
  kubectl exec client-c -- curl -s -o /dev/null --max-time 5 "http://$POD_IP:$port/" || code=$?
  # 7 is refused and 28 a timeout; anything else means the probe itself broke.
  case "$code" in
    0) fail "client-c reached the server pod directly on port $port" ;;
    7 | 28) pass "a direct request to the server pod's port $port is refused" ;;
    *) fail "could not probe port $port directly (exit $code)" ;;
  esac
done

if [ "$FAILURES" -gt 0 ]; then
  printf '%s check(s) failed\n' "$FAILURES"
  exit 1
fi
printf 'all checks passed\n'
