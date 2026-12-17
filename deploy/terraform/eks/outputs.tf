output "region" {
  description = "AWS region of the stack."
  value       = var.region
}

output "cluster_name" {
  description = "EKS cluster name, for aws eks update-kubeconfig."
  value       = module.eks.cluster_name
}

output "ecr_gateway_url" {
  description = "ECR repository URL of the gateway image."
  value       = aws_ecr_repository.image["gateway"].repository_url
}

output "ecr_mockupstream_url" {
  description = "ECR repository URL of the mock upstream image."
  value       = aws_ecr_repository.image["mockupstream"].repository_url
}
