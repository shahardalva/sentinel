data "aws_availability_zones" "available" {
  # Only zones every account has, not opt-in Local Zones.
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
  # Zones where EKS can't place a control plane. Zone names map to
  # different physical zones per account; IDs don't.
  exclude_zone_ids = ["use1-az3", "usw1-az2", "cac1-az3"]
}

locals {
  # Two zones: enough for the gateway's two replicas to survive losing one.
  azs = slice(data.aws_availability_zones.available.names, 0, 2)
}

# Nodes sit in private subnets and reach ECR and the internet through one
# NAT gateway: one per zone would survive a zone outage but cost double,
# which a demo doesn't need.
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "6.9.0"

  name = var.name
  cidr = "10.0.0.0/16"
  azs  = local.azs

  private_subnets = ["10.0.0.0/19", "10.0.32.0/19"]
  public_subnets  = ["10.0.96.0/24", "10.0.97.0/24"]

  enable_nat_gateway = true
  single_nat_gateway = true

  # Where the AWS load balancer controller would place load balancers.
  public_subnet_tags  = { "kubernetes.io/role/elb" = 1 }
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = 1 }
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "21.30.2"

  name               = var.name
  kubernetes_version = var.kubernetes_version

  # Public endpoint for kubectl from the operator's machine, limited to
  # admin_cidrs; nodes use the private one.
  endpoint_public_access       = true
  endpoint_public_access_cidrs = var.admin_cidrs
  endpoint_private_access      = true

  # Whoever runs apply gets cluster admin through an access entry, so
  # kubectl works right after. Nothing else is granted.
  enable_cluster_creator_admin_permissions = true

  # The KMS key for secrets encryption: the shortest wait AWS allows
  # once destroy schedules its deletion (the default is 30 days).
  kms_key_deletion_window_in_days = 7

  vpc_id     = module.vpc.vpc_id
  subnet_ids = module.vpc.private_subnets

  addons = {
    vpc-cni = {
      # Before the nodes, so pods get IPs from the first boot.
      before_compute = true
    }
    kube-proxy = {}
    coredns    = {}
  }

  eks_managed_node_groups = {
    default = {
      ami_type       = "AL2023_x86_64_STANDARD"
      instance_types = [var.node_instance_type]

      min_size     = 1
      max_size     = var.node_count + 1
      desired_size = var.node_count
    }
  }
}

# One repository per image. Tags are immutable: a tag is a commit, so what
# runs is always known. force_delete lets destroy remove pushed images.
resource "aws_ecr_repository" "image" {
  for_each = toset(["gateway", "mockupstream"])

  name                 = "${var.name}-${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "image" {
  for_each   = aws_ecr_repository.image
  repository = each.value.name

  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 10 images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 10
      }
      action = { type = "expire" }
    }]
  })
}
