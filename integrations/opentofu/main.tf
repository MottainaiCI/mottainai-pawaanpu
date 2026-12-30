# Configure and verify a machine after its creation. The state of the
# infrastructure remains of OpenTofu: the runtime only executes the commands.
#
# The image of the machine must contain mottainai-pawaanpu with a certificate
# signed by the CA of var.pawaanpu_ca.
variable "host" { type = string }
variable "pawaanpu_cert" { type = string }
variable "pawaanpu_key" { type = string }
variable "pawaanpu_ca" { type = string }

locals {
  pawaanpu = {
    PAWAANPU_ENDPOINT = "tcp:${var.host}"
    PAWAANPU_CERT     = var.pawaanpu_cert # Paths, not the content.
    PAWAANPU_KEY      = var.pawaanpu_key
    PAWAANPU_CA       = var.pawaanpu_ca
  }
}

resource "terraform_data" "configure" {
  # Repeat it when the scripts or the machine change.
  triggers_replace = [var.host, sha256(join("", [for f in sort(fileset("${path.module}/scripts", "**")) : filesha256("${path.module}/scripts/${f}")]))]

  provisioner "local-exec" {
    # Wait for the runtime during the boot.
    command     = "for i in $(seq 60); do pawaanpuctl health >/dev/null 2>&1 && exit 0; sleep 5; done; exit 1"
    environment = local.pawaanpu
  }

  provisioner "local-exec" {
    command     = "pawaanpuctl run --workspace-from '${path.module}/scripts' --max-duration 30m -- sh ./configure.sh"
    environment = local.pawaanpu
  }
}

# The provider external inherits the environment: export the PAWAANPU_* variables.
check "service" {
  data "external" "health" {
    program = ["sh", "-c", "pawaanpuctl run --workspace-from '${path.module}/scripts' -- sh ./check.sh >&2 && echo '{\"ok\":\"true\"}' || echo '{\"ok\":\"false\"}'"]
  }
  assert {
    condition     = data.external.health.result.ok == "true"
    error_message = "The verification of the machine failed."
  }
}
