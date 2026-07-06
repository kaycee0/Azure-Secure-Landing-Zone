variable "rg_name" {
  type    = string
  default = "rg-seclab-compute"
}

variable "location" {
  type    = string
  default = "uksouth"
}

variable "acr_name" {
  description = "Container registry name — must be globally unique, alphanumeric only."
  type        = string
  default     = "acrseclab"
}

variable "key_vault_name" {
  description = "Key Vault name — must be globally unique, 3-24 chars."
  type        = string
  default     = "kv-seclab"
}

variable "apim_name" {
  description = "API Management service name — must be globally unique."
  type        = string
  default     = "apim-seclab"
}

variable "apim_publisher_email" {
  description = "Email address for APIM notifications."
  type        = string
}

variable "api_app_client_id" {
  description = "Entra app registration client ID for JWT audience validation."
  type        = string
}

variable "app_subnet_id" {
  description = "Subnet ID for AKS nodes. From networking module output."
  type        = string
}

variable "law_id" {
  description = "Log Analytics Workspace resource ID for AKS monitoring."
  type        = string
}