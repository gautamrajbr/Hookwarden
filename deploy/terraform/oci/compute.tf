data "oci_core_images" "ubuntu_arm" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04"
  shape                    = "VM.Standard.A1.Flex"
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

resource "random_password" "session" {
  length  = 48
  special = false
}

locals {
  env = merge({
    HOOKWARDEN_ROLE         = "all"
    PUBLIC_URL              = "${local.tls_enabled ? "https" : "http"}://${var.public_hostname}"
    TRUST_PROXY_HOPS        = "1"
    DATABASE_URL            = local.database_url
    SESSION_SECRET          = random_password.session.result
    KEY_PROVIDER            = "oci-vault"
    OCI_AUTH                = "instance_principal"
    OCI_KMS_CRYPTO_ENDPOINT = oci_kms_vault.main.crypto_endpoint
    OCI_KMS_KEY_ID          = oci_kms_key.master.id
    HOOKWARDEN_WRAPPED_KEY  = oci_kms_generated_key.data.ciphertext
    INSECURE_COOKIES        = local.tls_enabled ? "false" : "true"
  }, var.hookwarden_env)
}

resource "oci_core_instance" "app" {
  compartment_id      = var.compartment_ocid
  availability_domain = local.ad
  display_name        = "${var.name}-app"
  shape               = "VM.Standard.A1.Flex"

  shape_config {
    ocpus         = var.instance_ocpus
    memory_in_gbs = var.instance_memory_gbs
  }

  source_details {
    source_type = "image"
    source_id   = data.oci_core_images.ubuntu_arm.images[0].id
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.private.id
    assign_public_ip = false
    nsg_ids          = [oci_core_network_security_group.app.id]
  }

  # IMDSv2 only: user data holds the DB password and session secret (never the master key).
  instance_options {
    are_legacy_imds_endpoints_disabled = true
  }

  metadata = merge(
    {
      user_data = base64encode(templatefile("${path.module}/cloud-init.yaml.tftpl", {
        image       = var.hookwarden_image
        env         = local.env
        self_hosted = !local.managed_database
        db_password = random_password.db.result
      }))
    },
    var.ssh_public_key == "" ? {} : { ssh_authorized_keys = var.ssh_public_key },
  )

  lifecycle {
    ignore_changes = [source_details[0].source_id] # newer images must not replace the instance
  }
}
