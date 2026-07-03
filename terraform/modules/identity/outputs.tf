output "sec_admin_object_id" {
  description = "Object ID of sec-admin — needed by later modules (e.g. Key Vault access)"
  value       = azuread_user.sec_admin.object_id
}

output "sec_developer_object_id" {
  value = azuread_user.sec_developer.object_id
}

output "sec_reader_object_id" {
  value = azuread_user.sec_reader.object_id
}