variable "rg_name" {
  type    = string
  default = "rg-seclab-networking"
}

variable "location" {
  type    = string
  default = "uksouth"
}

variable "law_workspace_id" {
  description = "Log Analytics Workspace workspace ID (GUID) for NSG flow logs."
  type        = string
}

variable "law_resource_id" {
  description = "Full resource ID of the Log Analytics Workspace."
  type        = string
}

variable "storage_account_id" {
  description = "Storage account ID for NSG flow log storage and private endpoint."
  type        = string
}

variable "key_vault_id" {
  description = "Key Vault resource ID for private endpoint. From security module output."
  type        = string
}

variable "acr_id" {
  description = "Container Registry resource ID for private endpoint. From compute module output."
  type        = string
}

