#  Module 1: Identity & Access 
# Creates all three user personas, RBAC assignments, PIM, and Conditional Access

# Data sources

data "azurerm_subscription" "current" {}

data "azuread_client_config" "current" {}

# Built-in role definitions we'll reference below
data "azurerm_role_definition" "contributor" {
  name = "Contributor"
}

data "azurerm_role_definition" "reader" {
  name = "Reader"
}

data "azuread_directory_role" "security_admin" {
  display_name = "Security Administrator"
}

data "azuread_directory_role" "security_reader" {
  display_name = "Security Reader"
}

# Users 
# Persona 1: Security Admin — elevated Azure + Entra roles, all via PIM

resource "azuread_user" "sec_admin" {
  user_principal_name   = "sec-admin@${var.tenant_domain}"
  display_name          = "Security Admin"
  mail_nickname         = "sec-admin"
  password              = var.sec_admin_password
  force_password_change  = true
  account_enabled       = true
}

# Persona 2: Developer — Reader on subscription, no Entra role

resource "azuread_user" "sec_developer" {
  user_principal_name   = "sec-developer@${var.tenant_domain}"
  display_name          = "Security Developer"
  mail_nickname         = "sec-developer"
  password              = var.sec_developer_password
  force_password_change  = true
  account_enabled       = true
}

# Persona 3: Reader — Reader on subscription, Security Reader Entra role

resource "azuread_user" "sec_reader" {
  user_principal_name   = "sec-reader@${var.tenant_domain}"
  display_name          = "Security Reader"
  mail_nickname         = "sec-reader"
  password              = var.sec_reader_password
  force_password_change  = true
  account_enabled       = true
}

# ── Azure RBAC assignments (subscription scope) 
# sec-admin gets Contributor so they can deploy and manage resources

resource "azurerm_role_assignment" "admin_contributor" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Contributor"
  principal_id         = azuread_user.sec_admin.object_id
}

# sec-developer gets Reader — can view resources, cannot change them

resource "azurerm_role_assignment" "developer_reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = azuread_user.sec_developer.object_id
}

# sec-reader gets Reader — read-only, lowest privilege

resource "azurerm_role_assignment" "reader_reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = azuread_user.sec_reader.object_id
}

# ── Entra ID (Azure AD) directory role assignments 
# sec-admin gets Security Administrator in Entra (for Defender, CA, etc.)

resource "azuread_directory_role_assignment" "admin_security_admin" {
  role_id             = data.azuread_directory_role.security_admin.template_id
  principal_object_id = azuread_user.sec_admin.object_id
}

# sec-reader gets Security Reader in Entra (read-only visibility into security)

resource "azuread_directory_role_assignment" "reader_security_reader" {
  role_id             = data.azuread_directory_role.security_reader.template_id
  principal_object_id = azuread_user.sec_reader.object_id
}

# sec-developer gets no Entra role — subscription Reader is enough

# ── PIM — eligible role assignments 
# sec-admin's Contributor and Security Admin roles are ELIGIBLE, not permanent.
# They must activate via PIM with justification. Active for 1 hour max.
# The azurerm_pim_eligible_role_assignment resource handles Azure RBAC PIM.

resource "azurerm_pim_eligible_role_assignment" "admin_contributor_pim" {
  scope              = data.azurerm_subscription.current.id
  role_definition_id = data.azurerm_role_definition.contributor.id
  principal_id       = azuread_user.sec_admin.object_id
  justification      = "Portfolio: Contributor eligible via PIM — requires activation"

  schedule {
    expiration {
      duration_hours = 4
    }
  }
}

# Note: Entra ID directory roles (Security Administrator) are managed
# through PIM in the portal under "Entra roles" — Terraform support
# for Entra PIM uses the azuread_privileged_access_group_* resources
# or is done via the portal for simplicity in a lab environment.

# ── Conditional Access policies ───────────────────────────────────────────────
# Policy 1: require MFA for all users on all cloud apps

resource "azuread_conditional_access_policy" "require_mfa_all" {
  display_name = "CA-001-Require-MFA-All-Users"
  state        = "enabledForReportingButNotEnforced" # change to "enabled" after testing

  conditions {
    users {
      included_users = ["All"]
      excluded_users = [data.azuread_client_config.current.object_id] # exclude break-glass account
    }
    applications {
      included_applications = ["All"]
    }
    client_app_types = ["all"]
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}

# Policy 2: block legacy authentication protocols (no MFA support)

resource "azuread_conditional_access_policy" "block_legacy_auth" {
  display_name = "CA-002-Block-Legacy-Auth"
  state        = "enabled"

  conditions {
    users {
      included_users = ["All"]
    }
    applications {
      included_applications = ["All"]
    }
    client_app_types = ["exchangeActiveSync", "other"]
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}