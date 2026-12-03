# ProxMock Nexus

A lightweight, self-hosted control plane and dashboard for **Proxmox VE** and **Dell iDRAC** (Redfish), designed to run inside an LXC container with zero external Python dependencies.

## What It Does

- **Proxmox VE Monitoring & Control:** View node CPU, RAM, storage pools, ZFS, services, VMs, and LXC containers with built-in request caching and pacing to prevent Proxmox API worker stalls.
- **Browser Web Shell:** Open interactive shells via Proxmox `termproxy` WebSockets.
- **Dell iDRAC Telemetry:** Monitor system health, power wattage, temperatures, fan RPMs, PSU status, UID LED state, and power controls.
- **Access & Audit Controls:** Manage user roles (`Admin`, `Operator`, `Viewer`), task and system logs, audit history, and webhook alerts.
- <img width="1916" height="965" alt="image" src="https://github.com/user-attachments/assets/4511e334-b185-48f8-9175-d79eba38f510" />


## Download & Install (Proxmox VE Host)

Run this single command as `root` in your **Proxmox VE node shell** to create a Debian 12 LXC container, set up a Proxmox API token, and start ProxMock Nexus:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main/install.sh)"
