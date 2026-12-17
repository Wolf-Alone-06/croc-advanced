#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="${LAB_DIR:-/tmp/croc-vmlab}"
BASE_IMG="${BASE_IMG:-$LAB_DIR/base/noble-server-cloudimg-amd64.img}"
SSH_PUB="${SSH_PUB:-$LAB_DIR/vmlab_ssh_key.pub}"
VIRSH="virsh -c qemu:///system"

if [ ! -f "$BASE_IMG" ]; then
    echo "ERROR: base image not found at $BASE_IMG" >&2
    exit 1
fi
if [ ! -f "$SSH_PUB" ]; then
    echo "ERROR: SSH public key not found at $SSH_PUB" >&2
    exit 1
fi

PUBKEY_STR="$(cat "$SSH_PUB")"
mkdir -p "$LAB_DIR/cloudinit" "$LAB_DIR/logs"

# VM definitions: name|ip|mac|ram_mb|vcpus
VMS=(
    "croc-infra|192.168.122.201|52:54:00:c0:0c:01|512|1"
    "croc-relay1|192.168.122.202|52:54:00:c0:0c:02|512|1"
    "croc-relay2|192.168.122.203|52:54:00:c0:0c:03|512|1"
    "croc-relay3|192.168.122.204|52:54:00:c0:0c:04|512|1"
    "croc-sender|192.168.122.205|52:54:00:c0:0c:05|768|1"
    "croc-receiver|192.168.122.206|52:54:00:c0:0c:06|768|1"
)

TARGET_FILTER="${1:-all}"

for spec in "${VMS[@]}"; do
    IFS='|' read -r name ip mac ram_mb vcpus <<< "$spec"
    if [ "$TARGET_FILTER" != "all" ] && [ "$TARGET_FILTER" != "$name" ]; then
        continue
    fi

    if $VIRSH dominfo "$name" >/dev/null 2>&1; then
        state="$($VIRSH domstate "$name" | tr -d '\r\n')"
        echo "[*] VM $name already exists (state: $state)"
        if [ "$state" != "running" ]; then
            $VIRSH start "$name"
        fi
        continue
    fi

    disk_path="$LAB_DIR/${name}.qcow2"
    ci_dir="$LAB_DIR/cloudinit/${name}"
    seed_iso="$LAB_DIR/cloudinit/${name}-seed.iso"
    mkdir -p "$ci_dir"

    rm -f "$disk_path" "$seed_iso"
    qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$disk_path" 6G >/dev/null

    cat > "$ci_dir/meta-data" <<EOF
instance-id: ${name}-01
local-hostname: ${name}
EOF

    cat > "$ci_dir/user-data" <<EOF
#cloud-config
hostname: ${name}
manage_etc_hosts: true
users:
  - name: lab
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - ${PUBKEY_STR}
ssh_pwauth: false
package_update: false
disable_root: true
EOF

    cat > "$ci_dir/network-config" <<EOF
network:
  version: 2
  ethernets:
    id0:
      match:
        macaddress: "${mac}"
      dhcp4: false
      addresses:
        - ${ip}/24
      routes:
        - to: default
          via: 192.168.122.1
      nameservers:
        addresses:
          - 192.168.122.1
          - 1.1.1.1
EOF

    xorriso -as mkisofs \
        -output "$seed_iso" \
        -volid cidata \
        -joliet \
        -rock \
        "$ci_dir/meta-data" \
        "$ci_dir/user-data" \
        "$ci_dir/network-config" >/dev/null 2>&1

    virt-install \
        --connect qemu:///system \
        --name "$name" \
        --memory "$ram_mb" \
        --vcpus "$vcpus" \
        --disk "path=${disk_path},format=qcow2,bus=virtio" \
        --disk "path=${seed_iso},device=cdrom" \
        --network "network=default,model=virtio,mac=${mac}" \
        --os-variant ubuntu24.04 \
        --graphics none \
        --console pty,target.type=serial \
        --noautoconsole \
        --import >/dev/null

    echo "[+] Provisioned and started VM $name ($ip, ${ram_mb} MiB, MAC $mac)"
done
