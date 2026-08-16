output "vm_ips" {
  description = "Map of VM name -> lab IP, for the Ansible inventory."
  value       = { for name, spec in var.vms : name => spec.ip }
}

output "control_plane_ip" {
  description = "IP of the k3s server / 5G control-plane node."
  value       = var.vms["mc-control"].ip
}

output "attacker_ip" {
  description = "IP of the harness/attacker VM."
  value       = var.vms["mc-attacker"].ip
}
