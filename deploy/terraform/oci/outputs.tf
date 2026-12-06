output "load_balancer_ip" {
  description = "Point the DNS A record for public_hostname here."
  value       = oci_load_balancer_load_balancer.main.ip_address_details[0].ip_address
}

output "ui_url" {
  value = "${local.tls_enabled ? "https" : "http"}://${var.public_hostname}/ui"
}

output "ingest_url_prefix" {
  description = "Provider webhook URLs are <this>/<endpoint-slug>."
  value       = "${local.tls_enabled ? "https" : "http"}://${var.public_hostname}/in"
}

output "instance_private_ip" {
  value = oci_core_instance.app.private_ip
}

output "vault_key_id" {
  value = oci_kms_key.master.id
}
