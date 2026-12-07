resource "azurerm_key_vault_key" "wrap" {
  name     = "wrap"
  key_type = "RSA-HSM"
  key_size = 3072
}
