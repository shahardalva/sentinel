# Sentinel on AWS EKS

Terraform in `deploy/terraform/eks` creates a VPC, an EKS cluster with one
managed node group, and two ECR repositories. `deploy/eks/deploy.sh` builds
and pushes the images, applies the manifests in `deploy/k8s`, and runs a
smoke test. Every upstream points at the in-cluster mock with dummy keys,
so nothing reaches a real LLM API.

## What it creates

- **VPC**: two zones, private subnets for the nodes, public ones for the
  NAT gateway. A single NAT gateway: cheaper, but a zone outage cuts the
  other zone's egress. Fine for a demo, not for production.
- **EKS**: the API endpoint is public but limited to `admin_cidrs`, plus a
  private endpoint for the nodes. The identity that runs `apply` gets
  cluster admin through an access entry, and nothing else is granted.
  Kubernetes secrets are encrypted with a KMS key the module creates.
- **Node group**: `node_count` (default 2) `t3.medium` nodes, Amazon Linux
  2023, in the private subnets.
- **ECR**: `sentinel-gateway` and `sentinel-mockupstream`, immutable tags
  (a tag is a commit), scan on push, last 10 images kept.

In the cluster, namespace `sentinel` enforces the `restricted` Pod Security
Standard. The gateway runs two replicas, spread across zones when the nodes allow (best effort), with a
PodDisruptionBudget, rolling updates with `maxUnavailable: 0`, and the
probes from `GET /livez` and `GET /readyz` (see the main README,
Observability). A native `preStop` sleep keeps the listener open while the
endpoints drop the pod. The Service is ClusterIP: no load balancer to pay
for or to leave behind.

Not included yet: Redis (rate limiting is off), Postgres (client keys come
from `SENTINEL_API_KEYS`), an Ingress or load balancer, autoscaling, a
NetworkPolicy for the metrics port, and remote Terraform state.

## Cost

Roughly $0.25 an hour in `us-east-1` while it runs: the EKS control plane,
two `t3.medium` nodes and the NAT gateway, plus a little for the control
plane's CloudWatch logs (the module keeps them 90 days; destroy deletes
them). Check current prices before you apply. Destroy it as soon as you're done. Destroying schedules the KMS key
for deletion after 7 days, which costs a few cents.

## Prerequisites

- An AWS account and credentials with rights to create these resources
  (`aws sts get-caller-identity` shows who you are).
- AWS CLI v2, Terraform 1.9 or later, kubectl, Docker, Go, Git Bash.

## Run it

Every command runs in **Git Bash** (the quoting doesn't work in
PowerShell), from the repository root.

1. Allow only your current IP to reach the cluster's API endpoint. The
   file is gitignored; rewrite it if your IP changes.

   ```bash
   echo "admin_cidrs = [\"$(curl -s https://checkip.amazonaws.com)/32\"]" > deploy/terraform/eks/terraform.tfvars
   ```

2. Create the stack. It takes about 15 minutes; type `yes` after reading
   the plan.

   ```bash
   terraform -chdir=deploy/terraform/eks init
   ```

   ```bash
   terraform -chdir=deploy/terraform/eks apply
   ```

3. Deploy and smoke-test. It ends with `smoke test passed`. Commit any
   change to the image sources first: the image tag is the commit.

   ```bash
   deploy/eks/deploy.sh
   ```

   It writes its own kubeconfig to `deploy/k8s/local/kubeconfig` and
   leaves your current kubectl context alone. To use it in this shell:

   ```bash
   export KUBECONFIG="$PWD/deploy/k8s/local/kubeconfig"
   ```

4. See it running:

   ```bash
   kubectl -n sentinel get nodes,pods,svc -o wide
   ```

5. Destroy everything:

   ```bash
   terraform -chdir=deploy/terraform/eks destroy
   ```

The dev certificates are renewed within 7 days of expiry, CA included;
during the rollout after a renewal the old gateway pods answer 502 until
the new ones are up. Old generated Secrets stay in the namespace until it
is deleted.

## Why these choices

- **Readiness only reflects the pod**: a shared dependency (the key store)
  would make every pod unready at once and leave the Service empty.
- **`maxUnavailable: 0` and a PDB**: a rollout or a node drain never takes
  serving capacity below one replica.
- **Native `preStop` sleep**: endpoint removal is asynchronous, and Go's
  `Shutdown` closes the listener at once. The distroless image has no
  `sleep` binary, so the kubelet sleeps instead.
- **Immutable ECR tags from the commit**: what runs is always a known
  commit, and a tag can't be overwritten by mistake.
