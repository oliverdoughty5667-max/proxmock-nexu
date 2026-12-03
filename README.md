# ProxMock Nexus

A lightweight, self-hosted control plane and dashboard for **Proxmox VE** and **Dell iDRAC** (Redfish), designed to run inside an LXC container with zero external Python dependencies.

## What It Does

- **Proxmox VE Monitoring & Control:** View node CPU, RAM, storage pools, ZFS, services, VMs, and LXC containers with built-in request caching and pacing to prevent Proxmox API worker stalls.
- **Browser Web Shell:** Open interactive shells via Proxmox `termproxy` WebSockets.
- **Dell iDRAC Telemetry:** Monitor system health, power wattage, temperatures, fan RPMs, PSU status, UID LED state, and power controls.
- **Access & Audit Controls:** Manage user roles (`Admin`, `Operator`, `Viewer`), task and system logs, audit history, and webhook alerts.
- <img width="1916" height="965" alt="image" src="https://github.com/user-attachments/assets/4511e334-b185-48f8-9175-d79eba38f510" />
<img width="1918" height="966" alt="image" src="https://github.com/user-attachments/assets/ba261767-141d-4966-9c49-d3d7dee1c1d7" />
<img width="1919" height="966" alt="image" src="https://github.com/user-attachments/assets/dc2b8fd9-0fad-4cd0-8194-033b65f5be18" />
<img width="1918" height="967" alt="image" src="https://github.com/user-attachments/assets/933dfb67-4ecc-4ca6-8a6d-11d4f2fcc28d" />
<img width="1879" height="433" alt="image" src="https://github.com/user-attachments/assets/612d5055-bd22-4555-a61b-597accc88c38" />





# What to Enter at Each Prompt
Container ID: Press Enter to use the CT number shown in brackets (or type another free number).

Container Hostname: Press Enter for proxmock (or type a name).

Rootfs Storage: Type local and press Enter (or press Enter if local is already shown).

Template Storage: Type local and press Enter (or press Enter if local is already shown).

Network Bridge: Press Enter for vmbr0.

IPv4 CIDR: Press Enter for dhcp (or enter a static IP like 192.168.1.180/24).

Gateway IP: Press Enter to skip if using dhcp, or enter your gateway IP if using a static IP.

## Download & Install (Proxmox VE Host)

Run this single command as `root` in your **Proxmox VE node shell** to create a Debian 12 LXC container, set up a Proxmox API token, and start ProxMock Nexus:


```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main/install.sh)"
