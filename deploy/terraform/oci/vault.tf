# Envelope encryption for Hookwarden's stored secrets (KEY_PROVIDER=oci-vault): a master key in
# OCI Vault wraps a data key; only the wrapped form reaches the instance. The instance unwraps it
# at boot with its own identity (instance principal), so no key material is on disk or in env.

resource "oci_kms_vault" "main" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name}-vault"
  vault_type     = "DEFAULT"
}

resource "oci_kms_key" "master" {
  compartment_id      = var.compartment_ocid
  display_name        = "${var.name}-master"
  management_endpoint = oci_kms_vault.main.management_endpoint
  protection_mode     = "HSM"
  key_shape {
    algorithm = "AES"
    length    = 32
  }
}

# Plaintext is never requested, so it never enters Terraform state.
resource "oci_kms_generated_key" "data" {
  crypto_endpoint       = oci_kms_vault.main.crypto_endpoint
  key_id                = oci_kms_key.master.id
  include_plaintext_key = false
  key_shape {
    algorithm = "AES"
    length    = 32
  }
}

resource "oci_identity_dynamic_group" "app" {
  compartment_id = var.tenancy_ocid
  name           = "${var.name}-app"
  description    = "Hookwarden instances"
  matching_rule  = "ALL {instance.id = '${oci_core_instance.app.id}'}"
}

resource "oci_identity_policy" "app_keys" {
  compartment_id = var.compartment_ocid
  name           = "${var.name}-app-keys"
  description    = "Hookwarden may unwrap its data key (decrypt only, this key only)"
  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.app.name} to use keys in compartment id ${var.compartment_ocid} where all {target.key.id = '${oci_kms_key.master.id}', request.permission = 'KEY_DECRYPT'}",
  ]
}
