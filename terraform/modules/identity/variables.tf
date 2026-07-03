variable "tenant_domain" {
  description = "Your Entra ID tenant domain, e.g. yourtenant.onmicrosoft.com"
  type        = string
}

variable "sec_admin_password" {
  description = "Temporary password for sec-admin — user must change on first login"
  type        = string
  sensitive   = true
}

variable "sec_developer_password" {
  description = "Temporary password for sec-developer"
  type        = string
  sensitive   = true
}

variable "sec_reader_password" {
  description = "Temporary password for sec-reader"
  type        = string
  sensitive   = true
}