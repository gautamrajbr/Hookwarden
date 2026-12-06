variable "region" {
  description = "OCI region, e.g. ap-mumbai-1."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID (dynamic groups live in the tenancy)."
  type        = string
}

variable "compartment_ocid" {
  description = "Compartment for every resource."
  type        = string
}

variable "name" {
  description = "Prefix for resource names."
  type        = string
  default     = "hookwarden"
}

variable "hookwarden_image" {
  description = "Container image, e.g. ghcr.io/<owner>/hookwarden:0.1.0 (pin a version)."
  type        = string
}

variable "vcn_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "instance_ocpus" {
  description = "Ampere A1 OCPUs (Always Free allows up to 4 in total)."
  type        = number
  default     = 2
}

variable "instance_memory_gbs" {
  type    = number
  default = 12
}

variable "ssh_public_key" {
  description = "Optional SSH key for break-glass access (instance is in a private subnet; use OCI Bastion)."
  type        = string
  default     = ""
}

variable "database_mode" {
  description = "managed = OCI Database with PostgreSQL; self_hosted = Postgres container on a block volume (cheaper)."
  type        = string
  default     = "self_hosted"
  validation {
    condition     = contains(["managed", "self_hosted"], var.database_mode)
    error_message = "database_mode must be managed or self_hosted."
  }
}

variable "managed_db_shape" {
  type    = string
  default = "PostgreSQL.VM.Standard.E5.Flex"
}

variable "managed_db_ocpus" {
  type    = number
  default = 2
}

variable "managed_db_memory_gbs" {
  type    = number
  default = 32
}

variable "self_hosted_volume_gbs" {
  type    = number
  default = 50
}

variable "public_hostname" {
  description = "Hostname users and providers will use (DNS A record → load balancer IP)."
  type        = string
}

variable "tls_certificate_pem" {
  description = "TLS certificate (PEM, full chain) for the load balancer. Empty = HTTP only (testing)."
  type        = string
  default     = ""
}

variable "tls_private_key_pem" {
  type      = string
  default   = ""
  sensitive = true
}

variable "allowed_ingress_cidrs" {
  description = "Who may reach the load balancer. Restrict the UI further at your proxy if needed."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "hookwarden_env" {
  description = "Extra environment variables for Hookwarden (non-secret settings)."
  type        = map(string)
  default     = {}
}
