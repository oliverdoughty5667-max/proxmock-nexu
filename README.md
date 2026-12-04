**ProxMock Nexus** is a lightweight, zero-dependency Python control plane for managing **Proxmox VE** nodes, VMs, LXC containers, ZFS storage, and **Dell iDRAC** (Redfish) hardware from a single web interface.

* **Author:** Oliver Doughty
* **Repository:** [oliverdoughty5667-max/proxmock-nexu](https://github.com/oliverdoughty5667-max/proxmock-nexu)
* **Current Release:** `v2.0.0`

---

## Features

* **Proxmox VE Management:** Live cluster/node telemetry, VM and LXC power controls, interactive shell access, snapshot creation/rollback, on-demand `vzdump` backups, bulk guest power actions, and ZFS pool health inspection.
* **Dell iDRAC Redfish Control:** Real-time power consumption (watts), thermal sensors, fan speeds, PSU status, chassis indicator LED toggle, system power actions, thermal profile switching (`Default`, `Performance`, `MinimumPower`), and one-time next-boot overrides (`PXE`, `BIOS`, `Virtual CD`).
* **Self-Service Profiles & RBAC:** Multi-user authentication with role-based permissions, custom display names, avatar initials/accent colors, and self-service password updates.
* **In-App GitHub Updater:** Check for new commits on `main` and apply updates directly from **Settings -> Update from GitHub** while preserving local user accounts and configuration.
* **Operations & Quality of Life:** Command palette (`Ctrl+K`), theme presets (`Dark Slate`, `Midnight OLED`, `High Contrast`), Wake-on-LAN magic packets, custom bookmarks, webhook alert testing, and JSON config backups.

---

## Quick Install (Proxmox VE Host)

Run the LXC installer script as `root` on your Proxmox VE host to provision a dedicated Debian container running `proxmock-nexus`:
