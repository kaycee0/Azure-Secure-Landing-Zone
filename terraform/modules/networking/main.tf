# ============================================================
# MODULE 2 — NETWORK & PERIMETER SECURITY
# File: terraform/modules/networking/main.tf
#
# Creates:
#   - Hub VNet (10.0.0.0/16) with Firewall + Bastion subnets
#   - Spoke VNet (10.1.0.0/16) with app + data subnets
#   - VNet peering (hub <-> spoke)
#   - NSG for app subnet (deny-all with explicit HTTPS allow)
#   - NSG for data subnet (only reachable from app subnet)
#   - NSG flow logs to Log Analytics
#   - Azure Firewall with HTTPS egress rule
#   - User Defined Route forcing all spoke egress through firewall
#   - Azure Bastion for secure VM access (no public IPs on VMs)
#   - Private endpoints for Key Vault and Storage
#   - Private DNS zones for private endpoint resolution
# ============================================================

data "azurerm_client_config" "current" {}

# ── Resource group ────────────────────────────────────────────

resource "azurerm_resource_group" "networking" {
  name     = var.rg_name
  location = var.location
}

# ── Hub VNet ─────────────────────────────────────────────────

resource "azurerm_virtual_network" "hub" {
  name                = "vnet-hub"
  address_space       = ["10.0.0.0/16"]
  location            = var.location
  resource_group_name = var.rg_name
}

# Azure Firewall requires a subnet named exactly "AzureFirewallSubnet"
# Minimum /26 prefix required by Azure
resource "azurerm_subnet" "firewall" {
  name                 = "AzureFirewallSubnet"
  resource_group_name  = var.rg_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.1.0/26"]
}

# Azure Bastion requires a subnet named exactly "AzureBastionSubnet"
# Minimum /27 prefix required by Azure
resource "azurerm_subnet" "bastion" {
  name                 = "AzureBastionSubnet"
  resource_group_name  = var.rg_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.2.0/27"]
}

# ── Spoke VNet ────────────────────────────────────────────────

resource "azurerm_virtual_network" "spoke" {
  name                = "vnet-spoke-app"
  address_space       = ["10.1.0.0/16"]
  location            = var.location
  resource_group_name = var.rg_name
}

resource "azurerm_subnet" "app" {
  name                 = "snet-app"
  resource_group_name  = var.rg_name
  virtual_network_name = azurerm_virtual_network.spoke.name
  address_prefixes     = ["10.1.1.0/24"]
}

resource "azurerm_subnet" "data" {
  name                 = "snet-data"
  resource_group_name  = var.rg_name
  virtual_network_name = azurerm_virtual_network.spoke.name
  address_prefixes     = ["10.1.2.0/24"]
}

# ── VNet peering (bidirectional) ──────────────────────────────

resource "azurerm_virtual_network_peering" "hub_to_spoke" {
  name                      = "hub-to-spoke"
  resource_group_name       = var.rg_name
  virtual_network_name      = azurerm_virtual_network.hub.name
  remote_virtual_network_id = azurerm_virtual_network.spoke.id
  allow_forwarded_traffic   = true
  allow_gateway_transit     = true
}

resource "azurerm_virtual_network_peering" "spoke_to_hub" {
  name                      = "spoke-to-hub"
  resource_group_name       = var.rg_name
  virtual_network_name      = azurerm_virtual_network.spoke.name
  remote_virtual_network_id = azurerm_virtual_network.hub.id
  allow_forwarded_traffic   = true
  use_remote_gateways       = false
}

# ── NSGs ──────────────────────────────────────────────────────

# App subnet NSG
# Allow HTTPS from internal RFC1918 space only
# Explicit deny-all as lowest priority (4096)
resource "azurerm_network_security_group" "app" {
  name                = "nsg-app"
  location            = var.location
  resource_group_name = var.rg_name

  security_rule {
    name                       = "Allow-HTTPS-Internal"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.0.0.0/8"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Allow-HTTP-Internal"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "80"
    source_address_prefix      = "10.0.0.0/8"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Allow-AzureLoadBalancer"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Deny-All-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# Data subnet NSG
# Only the app subnet (10.1.1.0/24) can reach data resources
# No internet access to data tier at all
resource "azurerm_network_security_group" "data" {
  name                = "nsg-data"
  location            = var.location
  resource_group_name = var.rg_name

  security_rule {
    name                       = "Allow-From-AppSubnet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "10.1.1.0/24"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Deny-All-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# Associate NSGs with subnets
resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

resource "azurerm_subnet_network_security_group_association" "data" {
  subnet_id                 = azurerm_subnet.data.id
  network_security_group_id = azurerm_network_security_group.data.id
}

# NSG flow logs — sends to Log Analytics for analysis in Sentinel
resource "azurerm_network_watcher" "main" {
  name                = "nw-seclab"
  location            = var.location
  resource_group_name = var.rg_name
}

resource "azurerm_network_watcher_flow_log" "app" {
  network_watcher_name      = azurerm_network_watcher.main.name
  resource_group_name       = var.rg_name
  name                      = "flowlog-nsg-app"
  target_resource_id = azurerm_network_security_group.app.id
  storage_account_id        = var.storage_account_id
  enabled                   = true
  version                   = 2

  retention_policy {
    enabled = true
    days    = 30
  }

  traffic_analytics {
    enabled               = true
    workspace_id          = var.law_workspace_id
    workspace_region      = var.location
    workspace_resource_id = var.law_resource_id
    interval_in_minutes   = 10
  }
}

resource "azurerm_network_watcher_flow_log" "data" {
  network_watcher_name      =  azurerm_network_watcher.main.name
  resource_group_name       = var.rg_name
  name                      = "flowlog-nsg-data"
  target_resource_id = azurerm_network_security_group.data.id
  storage_account_id        = var.storage_account_id
  enabled                   = true
  version                   = 2

  retention_policy {
    enabled = true
    days    = 30
  }

  traffic_analytics {
    enabled               = true
    workspace_id          = var.law_workspace_id
    workspace_region      = var.location
    workspace_resource_id = var.law_resource_id
    interval_in_minutes   = 10
  }
}

# ── Azure Firewall ────────────────────────────────────────────

resource "azurerm_public_ip" "firewall" {
  name                = "pip-fw-hub"
  location            = var.location
  resource_group_name = var.rg_name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_firewall_policy" "hub" {
  name                = "fp-hub"
  resource_group_name = var.rg_name
  location            = var.location
  sku                 = "Standard"
}

# Allow HTTPS egress from internal space only
# All other egress is denied by default
resource "azurerm_firewall_policy_rule_collection_group" "egress" {
  name               = "egress-rules"
  firewall_policy_id = azurerm_firewall_policy.hub.id
  priority           = 100

  network_rule_collection {
    name     = "allow-https-egress"
    priority = 100
    action   = "Allow"

    rule {
      name                  = "allow-https"
      protocols             = ["TCP"]
      source_addresses      = ["10.0.0.0/8"]
      destination_addresses = ["*"]
      destination_ports     = ["443"]
    }

    rule {
      name                  = "allow-dns"
      protocols             = ["UDP"]
      source_addresses      = ["10.0.0.0/8"]
      destination_addresses = ["*"]
      destination_ports     = ["53"]
    }
  }

  application_rule_collection {
    name     = "allow-azure-services"
    priority = 200
    action   = "Allow"

    rule {
      name             = "allow-azure-management"
      source_addresses = ["10.0.0.0/8"]
      destination_fqdns = [
        "management.azure.com",
        "login.microsoftonline.com",
        "graph.microsoft.com",
      ]
      protocols {
        type = "Https"
        port = 443
      }
    }
  }
}

resource "azurerm_firewall" "hub" {
  name                = "fw-hub"
  location            = var.location
  resource_group_name = var.rg_name
  sku_name            = "AZFW_VNet"
  sku_tier            = "Standard"
  firewall_policy_id  = azurerm_firewall_policy.hub.id

  ip_configuration {
    name                 = "fw-ipconfig"
    subnet_id            = azurerm_subnet.firewall.id
    public_ip_address_id = azurerm_public_ip.firewall.id
  }
}

# ── User Defined Route — force all spoke egress through firewall ──

resource "azurerm_route_table" "spoke" {
  name                          = "rt-spoke"
  location                      = var.location
  resource_group_name           = var.rg_name
  disable_bgp_route_propagation = true

  route {
    name                   = "default-to-firewall"
    address_prefix         = "0.0.0.0/0"
    next_hop_type          = "VirtualAppliance"
    next_hop_in_ip_address = azurerm_firewall.hub.ip_configuration[0].private_ip_address
  }
}

resource "azurerm_subnet_route_table_association" "app" {
  subnet_id      = azurerm_subnet.app.id
  route_table_id = azurerm_route_table.spoke.id
}

resource "azurerm_subnet_route_table_association" "data" {
  subnet_id      = azurerm_subnet.data.id
  route_table_id = azurerm_route_table.spoke.id
}

# ── Azure Bastion ─────────────────────────────────────────────
# Provides browser-based RDP/SSH to VMs — no public IPs on VMs needed

resource "azurerm_public_ip" "bastion" {
  name                = "pip-bastion"
  location            = var.location
  resource_group_name = var.rg_name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_bastion_host" "hub" {
  name                = "bas-hub"
  location            = var.location
  resource_group_name = var.rg_name
  sku                 = "Basic"

  ip_configuration {
    name                 = "bas-ipconfig"
    subnet_id            = azurerm_subnet.bastion.id
    public_ip_address_id = azurerm_public_ip.bastion.id
  }
}

# ── Private DNS zones ─────────────────────────────────────────
# Override public DNS so private endpoint names resolve to 10.x addresses

resource "azurerm_private_dns_zone" "keyvault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = var.rg_name
}

resource "azurerm_private_dns_zone" "storage_blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = var.rg_name
}

resource "azurerm_private_dns_zone" "acr" {
  name                = "privatelink.azurecr.io"
  resource_group_name = var.rg_name
}

# Link DNS zones to the spoke VNet
resource "azurerm_private_dns_zone_virtual_network_link" "kv_spoke" {
  name                  = "kv-dns-link-spoke"
  resource_group_name   = var.rg_name
  private_dns_zone_name = azurerm_private_dns_zone.keyvault.name
  virtual_network_id    = azurerm_virtual_network.spoke.id
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob_spoke" {
  name                  = "blob-dns-link-spoke"
  resource_group_name   = var.rg_name
  private_dns_zone_name = azurerm_private_dns_zone.storage_blob.name
  virtual_network_id    = azurerm_virtual_network.spoke.id
}

resource "azurerm_private_dns_zone_virtual_network_link" "acr_spoke" {
  name                  = "acr-dns-link-spoke"
  resource_group_name   = var.rg_name
  private_dns_zone_name = azurerm_private_dns_zone.acr.name
  virtual_network_id    = azurerm_virtual_network.spoke.id
}

# ── Private endpoints ─────────────────────────────────────────
# Key Vault and Storage are accessible only via private IP
# No public network access on either resource

resource "azurerm_private_endpoint" "keyvault" {
  name                = "pe-keyvault"
  location            = var.location
  resource_group_name = var.rg_name
  subnet_id           = azurerm_subnet.data.id

  private_service_connection {
    name                           = "kv-psc"
    private_connection_resource_id = var.key_vault_id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "kv-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.keyvault.id]
  }
}

resource "azurerm_private_endpoint" "storage" {
  name                = "pe-storage-blob"
  location            = var.location
  resource_group_name = var.rg_name
  subnet_id           = azurerm_subnet.data.id

  private_service_connection {
    name                           = "storage-psc"
    private_connection_resource_id = var.storage_account_id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "storage-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.storage_blob.id]
  }
}

resource "azurerm_private_endpoint" "acr" {
  name                = "pe-acr"
  location            = var.location
  resource_group_name = var.rg_name
  subnet_id           = azurerm_subnet.app.id

  private_service_connection {
    name                           = "acr-psc"
    private_connection_resource_id = var.acr_id
    subresource_names              = ["registry"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "acr-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.acr.id]
  }
}

