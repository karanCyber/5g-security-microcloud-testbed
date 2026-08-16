terraform {
  required_version = ">= 1.4.0"
  required_providers {
    libvirt = {
      source  = "dmacvicar/libvirt"
      version = "~> 0.7"
    }
  }
}

# --- Provider ---------------------------------------------------------------
# Default backend is local KVM via libvirt. A Proxmox variant lives in
# proxmox.tf.example — set var.provider_backend = "proxmox" and swap the files.
provider "libvirt" {
  uri = var.libvirt_uri
}

# --- Isolated lab network ---------------------------------------------------
# No route to the host uplink: offensive traffic never leaves the testbed.
resource "libvirt_network" "lab" {
  name      = "virbr-5g"
  mode      = "none"
  autostart = true
  addresses = [var.lab_cidr]
  dhcp { enabled = false }
}

# --- Base image -------------------------------------------------------------
resource "libvirt_volume" "base" {
  name   = "ubuntu-2204-base.qcow2"
  pool   = var.storage_pool
  source = var.base_image_url
  format = "qcow2"
}

# --- Per-VM disks -----------------------------------------------------------
resource "libvirt_volume" "vm" {
  for_each       = var.vms
  name           = "${each.key}.qcow2"
  pool           = var.storage_pool
  base_volume_id = libvirt_volume.base.id
  size           = each.value.disk_bytes
}

# --- cloud-init -------------------------------------------------------------
resource "libvirt_cloudinit_disk" "seed" {
  for_each = var.vms
  name     = "${each.key}-seed.iso"
  pool     = var.storage_pool
  user_data = templatefile("${path.module}/cloud-init/user-data.tpl", {
    hostname   = each.key
    ssh_pubkey = file(var.ssh_public_key)
    ip_addr    = each.value.ip
    gateway    = var.lab_gateway
  })
}

# --- Virtual machines -------------------------------------------------------
resource "libvirt_domain" "vm" {
  for_each = var.vms
  name     = each.key
  memory   = each.value.memory_mb
  vcpu     = each.value.vcpu

  cloudinit = libvirt_cloudinit_disk.seed[each.key].id

  network_interface {
    network_id     = libvirt_network.lab.id
    addresses      = [each.value.ip]
    wait_for_lease = false
  }

  disk { volume_id = libvirt_volume.vm[each.key].id }

  console {
    type        = "pty"
    target_port = "0"
    target_type = "serial"
  }
}
