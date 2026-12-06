# Deploying to Oracle Cloud (OCI)

`deploy/terraform/oci` builds a small production setup:

```
internet ──► Flexible LB (TLS, public subnet) ──► Ampere A1 VM :8080 (private subnet, no public IP)
                                                    │  docker compose: migrate → hookwarden (all roles)
                                                    │  outbound via NAT (PSP API, partners, destinations)
                                                    ├─► Postgres: managed (OCI Database with PostgreSQL)
                                                    │            or a container on a block volume
                                                    └─► OCI Vault (unwrap data key at boot, instance principal)
```

Network security groups allow only LB → app:8080 and app → db:5432. The master key never sits on
the VM: Terraform asks Vault for a data key **without** the plaintext and passes only the wrapped
form. At boot the instance unwraps it with its own identity. The policy allows `KEY_DECRYPT` on
that one key only.

> This walk-through has not been run end to end against a live tenancy yet. The configuration
> passes `terraform validate` and `tflint` (OCI provider 7.x) in CI. Expect small fixes on a
> first apply.

## Prerequisites

- An OCI tenancy and a compartment, plus API-key auth for Terraform (`~/.oci/config`).
- Permission to create a VCN, compute, LB, Vault and keys, plus a dynamic group and policy. Dynamic
  groups live in the tenancy, so creating them needs tenancy-level rights.
- A released image, e.g. `ghcr.io/<owner>/hookwarden:0.1.0`. Make the GHCR package public, or add
  registry credentials to cloud-init.
- A hostname you control, plus a TLS certificate for it (full chain + key, PEM).

## Steps

```sh
cd deploy/terraform/oci
cp terraform.tfvars.example terraform.tfvars      # fill in OCIDs, region, image, hostname
export TF_VAR_tls_certificate_pem="$(cat fullchain.pem)"
export TF_VAR_tls_private_key_pem="$(cat privkey.pem)"
terraform init
terraform plan -out tfplan
terraform apply tfplan
```

1. Point the DNS A record for `public_hostname` at the `load_balancer_ip` output.
2. Wait for the LB backend to turn healthy (`/readyz`). The first boot installs Docker, pulls the
   image, runs migrations and unwraps the key. If the new IAM policy has not spread yet, the app
   restarts until it has.
3. Create the first admin token on the VM (via OCI Bastion or the serial console):
   `sudo docker compose -f /opt/hookwarden/compose.yml run --rm app dist/cli/index.js token create --name me --role admin`
4. Open `ui_url`, paste the token, then add endpoints, PSP connections and flows.
5. Set each provider's webhook URL to `<ingest_url_prefix>/<endpoint-slug>`.

## Choices

| Variable                                 | Default       | Notes                                                                     |
| ---------------------------------------- | ------------- | ------------------------------------------------------------------------- |
| `database_mode`                          | `self_hosted` | `managed` uses OCI Database with PostgreSQL: backups and HA, at a cost.   |
| `instance_ocpus` / `instance_memory_gbs` | 2 / 12        | A1 Flex. Always Free covers up to 4 OCPUs and 24 GB in total.             |
| `allowed_ingress_cidrs`                  | `0.0.0.0/0`   | PSPs post from their own ranges; restrict if your providers publish them. |
| `hookwarden_env`                         | `{}`          | Extra settings, e.g. `{ RETENTION_EVENTS_DAYS = "14" }`.                  |

## Security notes

- Terraform state contains the database password and session secret (random). Keep state in a
  private, encrypted backend (OCI Object Storage with versioning), not on a laptop.
- Instance user data holds the same two values. IMDSv1 is disabled. Anyone who can read instance
  metadata from inside the VM can see them, but not the master key.
- Key rotation: create a new data key (`hookwarden keys generate` with `KEY_PROVIDER=oci-vault`),
  set it as `HOOKWARDEN_WRAPPED_KEY`, move the old one to `HOOKWARDEN_WRAPPED_KEY_PREVIOUS`,
  restart, then run `hookwarden keys rotate`.
- Managed Postgres connections use TLS without certificate verification (`sslmode=no-verify`)
  inside the VCN. For `verify-full`, mount the OCI CA bundle and change `database_url` in
  `database.tf`.
