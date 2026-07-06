# ============================================================
# MODULE 3 — CONTAINER & API SECURITY
# File: terraform/modules/compute/main.tf
#
# Creates:
#   - Azure Container Registry (no public access, Managed Identity)
#   - AKS cluster (Entra ID RBAC, Workload Identity, OIDC, Defender)
#   - AcrPull role assignment so AKS can pull images
#   - Key Vault for secrets (RBAC mode, no public access)
#   - CMK key and Disk Encryption Set
#   - Workload Identity federated credential for the pod
#   - API Management with OAuth 2.0 JWT validation policy
# ============================================================

data "azurerm_client_config" "current" {}

# Resource group 

resource "azurerm_resource_group" "compute" {
  name     = var.rg_name
  location = var.location
}

#  Azure Container Registry
# Admin user disabled — AKS uses Managed Identity to pull
# Public access disabled — accessible only via private endpoint

resource "azurerm_container_registry" "main" {
  name                          = var.acr_name
  resource_group_name           = var.rg_name
  location                      = var.location
  sku                           = "Standard"
  admin_enabled                 = false
  public_network_access_enabled = false
}

#  Key Vault
# RBAC mode — no access policies, uses IAM role assignments
# Public access disabled — accessible only via private endpoint
# Purge protection enabled — keys cannot be permanently deleted

resource "azurerm_key_vault" "main" {
  name                          = var.key_vault_name
  location                      = var.location
  resource_group_name           = var.rg_name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = 7
  purge_protection_enabled      = true
  public_network_access_enabled = false
}

# Grant the Terraform caller admin access to Key Vault
# so it can create keys and secrets
resource "azurerm_role_assignment" "terraform_kv_admin" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Administrator"
  principal_id         = data.azurerm_client_config.current.object_id
}

# Customer-managed key for disk and storage encryption
resource "azurerm_key_vault_key" "cmk" {
  name         = "cmk-disk"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["decrypt", "encrypt", "sign", "unwrapKey", "verify", "wrapKey"]

  depends_on = [azurerm_role_assignment.terraform_kv_admin]
}

# Disk Encryption Set — wraps the CMK for use with VM disks
resource "azurerm_disk_encryption_set" "main" {
  name                = "des-seclab"
  resource_group_name = var.rg_name
  location            = var.location
  key_vault_key_id    = azurerm_key_vault_key.cmk.id

  identity {
    type = "SystemAssigned"
  }
}

# Grant DES managed identity permission to use the CMK
resource "azurerm_role_assignment" "des_kv_crypto" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Crypto Service Encryption User"
  principal_id         = azurerm_disk_encryption_set.main.identity[0].principal_id
}

#  AKS cluster 

resource "azurerm_kubernetes_cluster" "main" {
  name                = "aks-seclab"
  location            = var.location
  resource_group_name = var.rg_name
  dns_prefix          = "aksseclab"
  kubernetes_version  = "1.29"
  # Encrypt node OS disks with CMK
  disk_encryption_set_id = azurerm_disk_encryption_set.main.id

  # Disable local admin account — Entra ID auth only
  local_account_disabled = true

  # Required for Workload Identity (pod-level OIDC auth to Key Vault)
  oidc_issuer_enabled       = true
  workload_identity_enabled = true

  # Entra ID RBAC — controls who can run kubectl commands
  azure_active_directory_role_based_access_control {
    azure_rbac_enabled = true
  }

  default_node_pool {
    name           = "system"
    vm_size        = "Standard_B2s"
    node_count     = 1
    vnet_subnet_id = var.app_subnet_id



  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin    = "azure"
    load_balancer_sku = "standard"
    # Force egress through the hub firewall (set up in Module 2)
    outbound_type = "userDefinedRouting"
  }

  # Send cluster logs and metrics to Log Analytics
  oms_agent {
    log_analytics_workspace_id = var.law_id
  }

  # Enable Microsoft Defender for Containers
  microsoft_defender {
    log_analytics_workspace_id = var.law_id
  }
}

# Grant AKS kubelet identity permission to pull from ACR
resource "azurerm_role_assignment" "aks_acr_pull" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_kubernetes_cluster.main.kubelet_identity[0].object_id
}

# Grant AKS identity Reader on the resource group
resource "azurerm_role_assignment" "aks_rg_reader" {
  scope                = azurerm_resource_group.compute.id
  role_definition_name = "Reader"
  principal_id         = azurerm_kubernetes_cluster.main.identity[0].principal_id
}

# ── Workload Identity for the API pod ─────────────────────────
# The pod uses this identity to authenticate to Key Vault via OIDC
# No credentials stored anywhere — the OIDC token is short-lived

resource "azurerm_user_assigned_identity" "api_workload" {
  name                = "id-api-workload"
  resource_group_name = var.rg_name
  location            = var.location
}

# Federated credential links the Kubernetes service account
# to the Azure managed identity via the AKS OIDC issuer
resource "azurerm_federated_identity_credential" "api_pod" {
  name                      = "api-pod-federated"
  user_assigned_identity_id = azurerm_user_assigned_identity.api_workload.id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = azurerm_kubernetes_cluster.main.oidc_issuer_url
  subject                   = "system:serviceaccount:default:api-workload-sa"
}

# Grant the pod identity permission to read secrets from Key Vault
resource "azurerm_role_assignment" "api_kv_secrets" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.api_workload.principal_id
}

# ── API Management ────────────────────────────────────────────
# Developer SKU — cheapest for the lab (~GBP 0.05/hour)
# Enforces OAuth 2.0 JWT validation, rate limiting, IP restrictions
# NOTE: APIM takes 30-45 minutes to deploy

resource "azurerm_api_management" "main" {
  name                 = var.apim_name
  location             = var.location
  resource_group_name  = var.rg_name
  publisher_name       = "SecLab"
  publisher_email      = var.apim_publisher_email
  sku_name             = "Developer_1"
  virtual_network_type = "None" # Internal VNet requires Premium SKU

  identity {
    type = "SystemAssigned"
  }
}

# Register the backend API
resource "azurerm_api_management_api" "secure_api" {
  name                  = "secure-api"
  resource_group_name   = var.rg_name
  api_management_name   = azurerm_api_management.main.name
  revision              = "1"
  display_name          = "Secure API"
  path                  = "api"
  protocols             = ["https"]
  subscription_required = false

  import {
    content_format = "openapi"
    content_value  = file("${path.module}/api-spec.yaml")
  }
}

# Apply security policies to all operations:
# 1. JWT validation (OAuth 2.0 bearer token from Entra ID)
# 2. Rate limiting (100 calls per 60 seconds per IP)
# 3. Remove server headers (hides implementation details)
resource "azurerm_api_management_api_policy" "secure_api" {
  api_name            = azurerm_api_management_api.secure_api.name
  api_management_name = azurerm_api_management.main.name
  resource_group_name = var.rg_name

  xml_content = <<XML
<policies>
  <inbound>
    <base />

    <!-- Validate OAuth 2.0 JWT from Entra ID -->
    <validate-jwt header-name="Authorization"
                  failed-validation-httpcode="401"
                  failed-validation-error-message="Unauthorized">
      <openid-config url="https://login.microsoftonline.com/${data.azurerm_client_config.current.tenant_id}/v2.0/.well-known/openid-configuration" />
      <required-claims>
        <claim name="aud" match="all">
          <value>${var.api_app_client_id}</value>
        </claim>
      </required-claims>
    </validate-jwt>

    <!-- Rate limit: 100 calls per 60 seconds per IP -->
    <rate-limit-by-key calls="100"
                       renewal-period="60"
                       counter-key="@(context.Request.IpAddress)"
                       increment-condition="@(context.Response.StatusCode < 500)" />

    <!-- Remove caller IP from forwarded headers -->
    <set-header name="X-Forwarded-For" exists-action="delete" />

  </inbound>
  <backend>
    <base />
  </backend>
  <outbound>
    <base />
    <!-- Strip server implementation headers -->
    <set-header name="X-Powered-By" exists-action="delete" />
    <set-header name="X-AspNet-Version" exists-action="delete" />
    <set-header name="Server" exists-action="delete" />
  </outbound>
  <on-error>
    <base />
  </on-error>
</policies>
XML
}
