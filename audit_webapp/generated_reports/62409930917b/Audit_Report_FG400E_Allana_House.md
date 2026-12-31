# Network Switch (`FG400E_Allana_House`) Security & Configuration Audit Report

**Target Configuration**: `FG400E_Allana_House_7-4_2933_202612291719.conf` (95,907 lines)  
**Device Hostname**: `FG400E_Allana_House` (FortiGate (Switch-Controller / FortiSwitch))  
**OS / Version**: `FG4H0E-7.4.13-FW-build2933-260929`  
**Audit Date**: December 30, 2026  
**Scope**: 89 Interfaces (82 active), 0 Access Ports, 0 Trunks, 89 SVIs, 0 Defined VLANs

---

## 1. Executive Summary

Findings breakdown: **1 Critical**, **0 High**, **1 Medium**, **0 Low/Hygiene**.

> [!CAUTION]
> **Top Urgent Risks**:
> 1. **[C1] Management Plane Exposure (Cleartext HTTP/Telnet, Unrestricted Admins or Excessive Timeout)**: Cleartext HTTP/Telnet exposes admin credentials on the wire; admin accounts without `trusthost` allow login attempts from any reachable subnet.

---

## 2. Device Profile & Control Plane Posture

| Parameter | Detected Configuration |
| :--- | :--- |
| **Hostname / Vendor** | `FG400E_Allana_House` / `FortiGate (Switch-Controller / FortiSwitch)` |
| **AAA / TACACS+ / RADIUS** | `aaa new-model`: `True`, External AAA: `True` |
| **SSH / HTTP / Password Enc** | `SSHv2`: `True`, `HTTP`: `True`, `HTTPS`: `True`, `svc-pw-enc`: `True` |
| **SNMP** | v1/v2c communities: `0` | SNMPv3 users: `1` |
| **STP & L2 Protections** | Mode: `Enabled`, BPDU Guard Def: `False`, DHCP Snooping: `False`, DAI: `False` |
| **NTP / Syslog** | NTP servers: `10.50.90.94` | Syslog: `10.50.90.17` |

---

## 3. CIS Benchmark Comparison — CIS Fortinet Benchmark & L2 Switch Baseline (FortiSwitchOS)

**Compliance Score**: **59%** (`6` Pass, `1` Partial, `4` Fail, `3` N/A out of `14` controls)

| Control ID | Section | Level | CIS Requirement | Current Switch Config | Status | Remediation |
| :--- | :--- | :-: | :--- | :--- | :-: | :--- |
| `CIS-1.1` | 1. Network & DNS | L1 | Ensure internal DNS servers are configured | Primary=10.106.20.30, Secondary=10.50.90.94 | **PASS** | Point `config system dns` to redundant internal DNS servers. |
| `CIS-1.2` | 1. Management Plane | L1 | Disable cleartext HTTP & Telnet on management interfaces | 4 interface(s) allow HTTP/Telnet | **FAIL** | Remove `http` and `telnet` from `allowaccess` on all system interfaces. |
| `CIS-1.3` | 1. Management Plane | L1 | Restrict administrator logins using trusted hosts | 1/6 admin(s) lack `trusthost` | **FAIL** | Configure `set trusthost1..N` on every `system admin` account. |
| `CIS-2.1` | 2. System Hardening | L1 | Enable pre-login / post-login legal warning banners | pre-login=enable, post-login=disable | **PASS** | Enable `pre-login-banner` with an authorized-use notice. |
| `CIS-2.2` | 2. System Hardening | L1 | Enforce admin idle timeout <= 15m and TLS 1.2/1.3 only | `admintimeout`=15m, SSL versions=`tlsv1-3` | **PASS** | Set `admintimeout 10` and `set admin-https-ssl-versions tlsv1-2 tlsv1-3`. |
| `CIS-2.3` | 2. System Hardening | L1 | Enable admin lockout threshold, strong-crypto & disable SSHv1 | lockout=0, ssh-v1=not disabled, strong-crypto=unset | **FAIL** | Set `admin-lockout-threshold 3`, `admin-ssh-v1 disable`, `strong-crypto enable`. |
| `CIS-2.4` | 2. Auth & AAA | L1 | Enable local password complexity policy | status=enable | **PASS** | Enable `config system password-policy` with complexity and length >= 12. |
| `CIS-2.5` | 2. Auth & AAA | L2 | Integrate centralized AAA (TACACS+ / RADIUS / LDAP) | External AAA configured | **PASS** | Configure `config user tacacs+` or `config user radius` with MFA. |
| `CIS-3.1` | 3. SNMP | L1 | Disable SNMPv1/v2c communities and require SNMPv3 authPriv | SNMP=enabled, v1/v2c communities=0, v3 users=1 | **PASS** | Remove all `config system snmp community` entries; use SNMPv3 `authPriv` if needed. |
| `CIS-4.1` | 4. Time & Logging | L1 | Configure authenticated enterprise NTP synchronization | ntpsync=False, auth=False, servers=10.50.90.94 | **FAIL** | Enable `set authentication enable` in `config system ntp` with internal NTP servers. |
| `CIS-4.2` | 4. Time & Logging | L1 | Forward encrypted unthrottled Syslog to SIEM | enabled=True, server=10.50.90.17, mode=n/a, enc=disable, filter=default | **PARTIAL** | Set `mode reliable`, `enc-algorithm high`, and `config log syslogd filter` `severity information`. |
| `CIS-5.1` | 5. L2 Switch Security | L1 | Eliminate default VLAN 1 access/native ports & prune trunks | VLAN-1 ports=0, unpruned trunks=0 | **N/A** | Move active ports off VLAN 1, shut unused ports, and prune `allowed-vlans` on trunks. |
| `CIS-5.2` | 5. L2 Switch Security | L1 | Enable STP with BPDU Guard on edge ports & Root Guard on uplinks | STP=enabled, missing BPDU Guard=0/0, Root Guard=No | **N/A** | Enable `stp-bpdu-guard enabled` on access ports and `stp-root-guard enabled` on trunks. |
| `CIS-5.3` | 5. L2 Switch Security | L2 | Enable first-hop L2 defenses (DHCP Snooping, Port Security, Storm Control) | DHCP trust ports=0, no port-sec=0/0, storm-control=0/0 ports | **N/A** | Configure `dhcp-snooping`, `port-security` (802.1X/MAC limit), and `storm-control`. |

---

## 4. Detailed Security Findings

### Critical Findings (1)

#### [C1] Management Plane Exposure (Cleartext HTTP/Telnet, Unrestricted Admins or Excessive Timeout)
* **Location**: System Interface / Admin (line 5)
* **Evidence**:
  * `mgmt` allows cleartext `http` (lines 82–88).
  * `port10` allows cleartext `http` (lines 156–165).
  * `port14` allows cleartext `http` (lines 198–207).
  * `VLAN_16` allows cleartext `http` (lines 414–423).
  * Admin account(s) have **no `trusthost` IP restriction**: `allananoc` (profile `super_admin`).
* **Impact**: Cleartext HTTP/Telnet exposes admin credentials on the wire; admin accounts without `trusthost` allow login attempts from any reachable subnet.
* **Remediation**:
  * Remove `http` and `telnet` from `allowaccess` on all system/SVI interfaces; permit `https` and `ssh` only.
  * Configure `set trusthost1..N` on every admin account restricting access to management jump hosts/NMS.
  * Set `admintimeout` to `10` minutes and restrict `admin-https-ssl-versions` to `tlsv1-2 tlsv1-3`.

### Medium Findings (1)

#### [M1] Time Synchronization (NTP) & Centralized Syslog Telemetry Gaps
* **Location**: NTP / Syslog (line 8102)
* **Evidence**:
  * NTP synchronization (`ntpsync`) is not enabled.
  * Syslog server `10.50.90.17` sends logs unencrypted (`mode=udp`, `enc-algorithm: disable`).
* **Impact**: Without authenticated NTP sync and unthrottled encrypted remote syslog, security events, link flaps, and login audits lack reliable timestamps or complete off-box retention.
* **Remediation**:
  * Enable authenticated internal NTP (`config system ntp` with `set ntpsync enable` and `set authentication enable`).
  * Enable `config log syslogd setting` with reliable TLS transport (`set mode reliable`, `set enc-algorithm high`) and set `config log syslogd filter` `severity` to `information`.

---

## 5. Interface & Port Security Matrix

| Interface | Status | Mode / VLAN | IP / Description | L2 Security Controls |
| :--- | :-: | :--- | :--- | :--- |
| `sys:ha` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:mgmt` | Active | `svi/mgmt` | `192.168.1.99 255.255.255.0` | `NoNeg` |
| `sys:port1` | Active | `svi/mgmt` | `172.16.52.1 255.255.255.0` | `NoNeg` |
| `sys:port2` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port3` | Active | `svi/mgmt` | `HA_Port` | `NoNeg` |
| `sys:port4` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port5` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port6` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port7` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port8` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port9` | Active | `svi/mgmt` | `10.106.17.1 255.255.255.0` | `NoNeg` |
| `sys:port10` | Shut | `svi/mgmt` | `10.106.160.1 255.255.255.0` | `NoNeg` |
| `sys:port11` | Active | `svi/mgmt` | `Test` | `NoNeg` |
| `sys:port12` | Shut | `svi/mgmt` | `172.16.200.1 255.255.255.0` | `NoNeg` |
| `sys:port13` | Active | `svi/mgmt` | `103.142.114.55 255.255.255.240` | `NoNeg` |
| `sys:port14` | Shut | `svi/mgmt` | `10.106.150.1 255.255.255.0` | `NoNeg` |
| `sys:port15` | Active | `svi/mgmt` | `59.163.35.157 255.255.255.224` | `NoNeg` |
| `sys:port16` | Active | `svi/mgmt` | `139.167.252.194 255.255.255.252` | `NoNeg` |
| `sys:port17` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port18` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port19` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port20` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port21` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port22` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port23` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port24` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port25` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port26` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port27` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:port28` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:s1` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:s2` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:vw1` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:vw2` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:modem` | Shut | `svi/mgmt` | `—` | `NoNeg` |
| `sys:naf.root` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:l2t.root` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ssl.root` | Active | `svi/mgmt` | `sslvpn tunnel interface` | `NoNeg` |
| `sys:GDH-Dubai` | Shut | `svi/mgmt` | `—` | `NoNeg` |
| `sys:LSD-MX95_tunnel` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SBD-A15-AH-MX85` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ABD-AH-MX95` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:MWT-AH-MX75` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:MWT2-AH-MX75` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ZBD-AH-MX85` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ZBD-AH-MX85-2` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ZamZam-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ZamZam-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SBD-A13-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:VLAN_16` | Active | `svi/mgmt (VLAN 16)` | `10.106.7.4 255.255.255.0` | `NoNeg` |
| `sys:VLAN_17` | Active | `svi/mgmt (VLAN 17)` | `10.106.8.4 255.255.255.0` | `NoNeg` |
| `sys:VLAN_19` | Active | `svi/mgmt (VLAN 19)` | `10.106.10.4 255.255.255.0` | `NoNeg` |
| `sys:ALG-01-AH-MX95` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ALG-02-AH-MX95` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:KHP-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ABD-02-AH-MX95` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:UNN-AH-MX85` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:UNN-02-AH-MX85` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:KHP-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SID-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SID-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:BNT-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:BNT-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SBD-A13-01` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:HSN_01_AH_MX68` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:JNPT-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:SBD-A15-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:KSG-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:KSG-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:LSD-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:BNG-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:Taloja-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-DC` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:Taloja-01-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH_Manglore` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:VIJ_02_MX68` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:VIJ_01_MX68` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:BNG-02-AH` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-AC` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-ALMENTOS` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-ALMENTOS_Sec` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-AC2` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:AH-DC2` | Shut | `svi/mgmt` | `—` | `NoNeg` |
| `sys:HSN_02_AH_MX68` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:ALG-rad-AH-MX95` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:OCI_FW` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:EMS_Remote_VPN` | Shut | `svi/mgmt` | `—` | `NoNeg` |
| `sys:EMS_VPN` | Active | `svi/mgmt` | `—` | `NoNeg` |
| `sys:EMS_JIO` | Active | `svi/mgmt` | `—` | `NoNeg` |