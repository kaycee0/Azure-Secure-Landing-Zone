output "app_subnet_id" {
  description = "ID of snet-app. Used by AKS, VMs, and identity module."
  value       = azurerm_subnet.app.id
}

output "data_subnet_id" {
  description = "ID of snet-data. Used by private endpoints."
  value       = azurerm_subnet.data.id
}

output "hub_vnet_id" {
  value = azurerm_virtual_network.hub.id
}

output "spoke_vnet_id" {
  value = azurerm_virtual_network.spoke.id
}

output "firewall_private_ip" {
  description = "Private IP of the Azure Firewall. Used to verify UDR routing."
  value       = azurerm_firewall.hub.ip_configuration[0].private_ip_address
}