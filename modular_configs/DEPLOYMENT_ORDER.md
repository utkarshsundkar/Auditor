# FortiGate Staged CLI Deployment Guide
**Source Device:** LTF_Kalina_Primary (SonicWall NSA 3600)  
**Target:** Fortinet FortiGate (FortiOS 6.x / 7.x)

To prevent dependency errors when pushing via FortiGate CLI, SSH console, or FortiManager, push the configuration files in the following exact sequence:

| Step | Script File | Description | Lines | Size |
| :---: | :--- | :--- | :---: | :---: |
| **01** | [`01_system_and_interfaces.conf`](./01_system_and_interfaces.conf) | Step 1: System Hostname, DNS & Network Interfaces | 133 | 3.3 KB |
| **02** | [`02_system_zones.conf`](./02_system_zones.conf) | Step 2: Security Zones (LAN, WAN, DMZ, VPN, SSLVPN, WLAN, MULTICAST) | 25 | 0.6 KB |
| **03** | [`03_firewall_addresses.conf`](./03_firewall_addresses.conf) | Step 3: Firewall Address Objects (Hosts, Subnets, Ranges, FQDNs) | 6,766 | 199.7 KB |
| **04** | [`04_firewall_address_groups.conf`](./04_firewall_address_groups.conf) | Step 4: Firewall Address Groups | 607 | 55.8 KB |
| **05** | [`05_firewall_services.conf`](./05_firewall_services.conf) | Step 5: Custom Services & Service Groups (TCP/UDP/ICMP) | 3,464 | 90.9 KB |
| **06** | [`06_nat_and_vips.conf`](./06_nat_and_vips.conf) | Step 6: Virtual IPs (DNAT) & Source NAT IP Pools | 136 | 3.8 KB |
| **07** | [`07_firewall_policies.conf`](./07_firewall_policies.conf) | Step 7: Firewall Security Access Policies | 1,863 | 57.8 KB |
| **08** | [`08_routing.conf`](./08_routing.conf) | Step 8: Static Routes & Policy Routes | 614 | 15.5 KB |
| **09** | [`09_dhcp_server.conf`](./09_dhcp_server.conf) | Step 9: DHCP Server Scopes & Static MAC Reservations | 143 | 4.4 KB |
| **10** | [`10_ipsec_vpn.conf`](./10_ipsec_vpn.conf) | Step 10: Site-to-Site IPsec VPN Phase 1 & Phase 2 Tunnels | 56 | 1.9 KB |

---

### Why this deployment order matters:
1. **01 Interfaces & 02 Zones** must be created before policies or routes can bind to them.
2. **03 Addresses & 05 Services** must exist before **04 Address Groups** and **05 Service Groups** can add them as members.
3. **06 VIPs & IP Pools** must be defined before **07 Firewall Policies** can reference DNAT mappings.
4. **07 Policies** require all zones, addresses, and services to be present in the datasource.
5. **08 Routes & 09 DHCP & 10 VPN** reference interfaces and zones established in Steps 1 & 2.
