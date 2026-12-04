# ProxMock Nexus

A lightweight, self-hosted control plane and dashboard for Proxmox VE and Dell iDRAC (Redfish), designed to run inside an LXC container with zero external Python dependencies.

What It Does

Proxmox VE Monitoring & Control: View node CPU, RAM, storage pools, ZFS, services, VMs, and LXC containers with built-in request caching and pacing to prevent Proxmox API worker stalls.
Browser Web Shell: Open interactive shells via Proxmox termproxy WebSockets.
Dell iDRAC Telemetry: Monitor system health, power wattage, temperatures, fan RPMs, PSU status, UID LED state, and power controls.
Access & Audit Controls: Manage user roles (Admin, Operator, Viewer), task and system logs, audit history, and webhook alerts.
image
image image image image
What to Enter at Each Prompt

Container ID: Press Enter to use the CT number shown in brackets (or type another free number).

Container Hostname: Press Enter for proxmock (or type a name).

Rootfs Storage: Type local and press Enter (or press Enter if local is already shown).

Template Storage: Type local and press Enter (or press Enter if local is already shown).

Network Bridge: Press Enter for vmbr0.

IPv4 CIDR: Press Enter for dhcp (or enter a static IP like 192.168.1.180/24).

Gateway IP: Press Enter to skip if using dhcp, or enter your gateway IP if using a static IP.

# Download & Install (Proxmox VE Host)

Run this single command as root in your Proxmox VE node shell to create a Debian 12 LXC container, set up a Proxmox API token, and start ProxMock Nexus:

bash -c "$(curl -fsSL https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main/install.sh)"
