output "acr_id" {
  description = "Container Registry resource ID. Used by networking module for private endpoint."
  value       = azurerm_container_registry.main.id
}

output "acr_login_server" {
  description = "ACR login server URL, e.g. acrseclab.azurecr.io"
  value       = azurerm_container_registry.main.login_server
}

output "aks_cluster_name" {
  value = azurerm_kubernetes_cluster.main.name
}

output "key_vault_id" {
  description = "Key Vault resource ID. Used by networking module for private endpoint."
  value       = azurerm_key_vault.main.id
}

output "key_vault_uri" {
  value = azurerm_key_vault.main.vault_uri
}

output "disk_encryption_set_id" {
  description = "DES resource ID. Used by compute module for VM disk encryption."
  value       = azurerm_disk_encryption_set.main.id
}

output "workload_identity_client_id" {
  description = "Client ID of the pod workload identity. Used in Kubernetes service account annotation."
  value       = azurerm_user_assigned_identity.api_workload.client_id
}