#!/usr/bin/env bash
# Deploys the gateway and the mock upstream to the EKS cluster made by
# deploy/terraform/eks, then smoke-tests it. Run from Git Bash or any bash,
# after terraform apply, with Docker running and AWS credentials set.
#
# Images are tagged with the commit, so run it on a clean tree. Every
# upstream points at the in-cluster mock: nothing reaches a real API.
set -euo pipefail

cd "$(dirname "$0")/../.."
tf() { terraform -chdir=deploy/terraform/eks "$@"; }

# Only what goes into the images: Terraform's lock file and the overlay
# may change around them.
if [ -n "$(git status --porcelain -- Dockerfile .dockerignore go.mod go.sum cmd internal)" ]; then
	echo "deploy: commit or stash changes to the image sources first; the image tag is the commit" >&2
	exit 1
fi
tag="$(git rev-parse --short=12 HEAD)"

region="$(tf output -raw region)"
cluster="$(tf output -raw cluster_name)"
gateway_repo="$(tf output -raw ecr_gateway_url)"
mock_repo="$(tf output -raw ecr_mockupstream_url)"
registry="${gateway_repo%%/*}"

local_dir=deploy/k8s/local
mkdir -p "$local_dir/certs"

# A kubeconfig of its own, so the user's current context (docker-desktop,
# say) stays as it was, and nothing points at the cluster after destroy.
export KUBECONFIG="$PWD/$local_dir/kubeconfig"
echo "== kubeconfig for $cluster in $region: $KUBECONFIG"
aws eks update-kubeconfig --region "$region" --name "$cluster"

echo "== images, tag $tag"
aws ecr get-login-password --region "$region" |
	docker login --username AWS --password-stdin "$registry"
# Tags are immutable in ECR: an image already pushed for this commit stays.
push() { # repo target
	local repo="$1" target="$2" name="${1#*/}"
	if aws ecr describe-images --region "$region" --repository-name "$name" \
		--image-ids imageTag="$tag" >/dev/null 2>&1; then
		echo "$name:$tag already pushed"
		return
	fi
	docker build --platform linux/amd64 --target "$target" -t "$repo:$tag" .
	docker push "$repo:$tag"
}
push "$gateway_repo" gateway
push "$mock_repo" mockupstream

echo "== overlay in $local_dir"
# The mock's certificate names "mockupstream", its Service name. Renewal
# (within 7 days of expiry) replaces the CA too: the gateway pods on the
# old CA answer 502 until their rollout ends.
go run ./cmd/devcerts -dir "$local_dir/certs" -renew-within 168h
# One client key per cluster, kept across deploys; never printed.
if [ ! -s "$local_dir/api-keys" ]; then
	(umask 077 && printf 'snl_%s' "$(openssl rand -hex 24)" >"$local_dir/api-keys")
fi
cat >"$local_dir/kustomization.yaml" <<EOF
# Written by deploy/eks/deploy.sh; gitignored.
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
namespace: sentinel
images:
  - name: sentinel-gateway
    newName: $gateway_repo
    newTag: "$tag"
  - name: sentinel-mockupstream
    newName: $mock_repo
    newTag: "$tag"
secretGenerator:
  - name: gateway-client-keys
    files:
      - api-keys
  - name: mock-tls
    files:
      - certs/server.pem
      - certs/server-key.pem
configMapGenerator:
  - name: upstream-ca
    files:
      - certs/ca.pem
EOF

echo "== apply"
kubectl apply -k "$local_dir"
kubectl -n sentinel rollout status deployment/mockupstream --timeout=5m
kubectl -n sentinel rollout status deployment/gateway --timeout=5m
kubectl -n sentinel get pods -o wide

echo "== smoke test through kubectl port-forward"
pf_log="$local_dir/port-forward.log"
kubectl -n sentinel port-forward service/gateway 18081:8081 >"$pf_log" 2>&1 &
pf=$!
trap 'kill "$pf" 2>/dev/null || true' EXIT
# Ready when kubectl says it forwards, not when anything answers on the
# port: something else may listen there.
for i in $(seq 1 30); do
	if ! kill -0 "$pf" 2>/dev/null; then
		echo "port-forward exited:" >&2
		cat "$pf_log" >&2
		exit 1
	fi
	if grep -q "Forwarding from" "$pf_log"; then break; fi
	if [ "$i" = 30 ]; then
		echo "port-forward not ready after 30 s:" >&2
		cat "$pf_log" >&2
		exit 1
	fi
	sleep 1
done
key="$(cat "$local_dir/api-keys")"
code="$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18081/v1/messages \
	-H "x-api-key: $key" -H 'content-type: application/json' \
	-d '{"model":"mock","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}')"
bad="$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18081/v1/messages \
	-H 'x-api-key: wrong' -H 'content-type: application/json' -d '{}')"
echo "with the client key: $code (want 200); with a wrong key: $bad (want 401)"
if [ "$code" != 200 ] || [ "$bad" != 401 ]; then
	echo "smoke test failed" >&2
	exit 1
fi
echo "smoke test passed"
