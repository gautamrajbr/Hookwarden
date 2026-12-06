resource "random_password" "db" {
  length  = 32
  special = false
}

# Managed: OCI Database with PostgreSQL in the private subnet, reachable only from the app NSG.
resource "oci_psql_db_system" "main" {
  count          = local.managed_database ? 1 : 0
  compartment_id = var.compartment_ocid
  display_name   = "${var.name}-db"
  db_version     = "16"
  shape          = var.managed_db_shape

  instance_count              = 1
  instance_ocpu_count         = var.managed_db_ocpus
  instance_memory_size_in_gbs = var.managed_db_memory_gbs

  network_details {
    subnet_id = oci_core_subnet.private.id
    nsg_ids   = [oci_core_network_security_group.db[0].id]
  }

  storage_details {
    system_type           = "OCI_OPTIMIZED_STORAGE"
    is_regionally_durable = true
  }

  credentials {
    username = "hookwarden"
    password_details {
      password_type = "PLAIN_TEXT"
      password      = random_password.db.result
    }
  }
}

# Self-hosted: a block volume for the Postgres container's data directory.
resource "oci_core_volume" "pgdata" {
  count               = local.managed_database ? 0 : 1
  compartment_id      = var.compartment_ocid
  availability_domain = local.ad
  display_name        = "${var.name}-pgdata"
  size_in_gbs         = var.self_hosted_volume_gbs
}

resource "oci_core_volume_attachment" "pgdata" {
  count           = local.managed_database ? 0 : 1
  attachment_type = "paravirtualized"
  instance_id     = oci_core_instance.app.id
  volume_id       = oci_core_volume.pgdata[0].id
  device          = "/dev/oracleoci/oraclevdb"
}

locals {
  database_url = local.managed_database ? format(
    # Encrypted inside the VCN; for certificate verification, mount the OCI CA bundle and use verify-full.
    "postgres://hookwarden:%s@%s:5432/postgres?sslmode=no-verify",
    random_password.db.result,
    oci_psql_db_system.main[0].network_details[0].primary_db_endpoint_private_ip,
  ) : format("postgres://hookwarden:%s@postgres:5432/hookwarden", random_password.db.result)
}
