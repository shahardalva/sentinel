variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Name of the cluster and prefix of the other resources."
  type        = string
  default     = "sentinel"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,30}$", var.name))
    error_message = "name must be lower-case letters, digits and hyphens, starting with a letter, at most 31 characters."
  }
}

variable "kubernetes_version" {
  description = "EKS Kubernetes version. Check the supported ones with: aws eks describe-cluster-versions."
  type        = string
  default     = "1.35"
}

variable "admin_cidrs" {
  description = "CIDRs allowed to reach the public Kubernetes API endpoint, such as your own IP as a /32."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && !endswith(c, "/0")])
    error_message = "admin_cidrs needs at least one valid CIDR, and never a /0: the API endpoint must not be open to the internet."
  }
}

variable "node_instance_type" {
  description = "EC2 instance type of the managed node group."
  type        = string
  default     = "t3.medium"
}

variable "node_count" {
  description = "Desired number of nodes; the group scales between 1 and node_count + 1."
  type        = number
  default     = 2

  validation {
    condition     = var.node_count >= 1 && var.node_count <= 5
    error_message = "node_count must be between 1 and 5."
  }
}
