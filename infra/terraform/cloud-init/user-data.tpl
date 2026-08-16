#cloud-config
hostname: ${hostname}
manage_etc_hosts: true
users:
  - name: labadmin
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${ssh_pubkey}
write_files:
  - path: /etc/netplan/60-lab.yaml
    content: |
      network:
        version: 2
        ethernets:
          enp1s0:
            addresses: [${ip_addr}/24]
            routes:
              - to: default
                via: ${gateway}
runcmd:
  - netplan apply
  - apt-get update
  - apt-get install -y python3 python3-apt
