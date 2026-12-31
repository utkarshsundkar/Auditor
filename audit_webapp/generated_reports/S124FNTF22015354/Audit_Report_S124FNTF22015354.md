# Network Switch (`S124FNTF22015354`) Security & Configuration Audit Report

**Target Configuration**: `S124FNTF22015354_19700831.conf` (842 lines)  
**Device Hostname**: `S124FNTF22015354` (FortiSwitch (FortiSwitchOS))  
**OS / Version**: `S124FN-7.00-FW-build071-220304`  
**Audit Date**: December 16, 2026  
**Scope**: 30 Interfaces (30 active), 27 Access Ports, 1 Trunks, 1 SVIs, 2 Defined VLANs

---

## 1. Executive Summary

Findings breakdown: **1 Critical**, **4 High**, **1 Medium**, **1 Low/Hygiene**.

> [!CAUTION]
> **Top Urgent Risks**:
> 1. **[C1] Management Plane Exposure (Cleartext HTTP/Telnet, Unrestricted Admins or Excessive Timeout)**: Cleartext HTTP/Telnet exposes admin credentials on the wire; admin accounts without `trusthost` allow login attempts from any reachable subnet.
> 2. **[H1] Missing Password Complexity Policy and/or Centralized AAA (TACACS+/RADIUS)**: Without an enforced password policy and centralized AAA, admins rely on static local passwords without complexity enforcement, central revocation, or MFA.
> 3. **[H2] Layer 2 VLAN Hopping Risks (Default VLAN 1 & Unpruned Trunks)**: Using default VLAN 1 on active/native ports and allowing all VLANs across trunks increases lateral blast radius and enables 802.1Q VLAN-hopping attacks.
> 4. **[H3] Spanning Tree Protocol (STP) Loop & Root-Hijack Risks**: Disabling STP or omitting BPDU Guard/Root Guard allows rogue switches or loops on edge ports to crash the L2 broadcast domain or hijack the STP root bridge.

---

## 2. Device Profile & Control Plane Posture

| Parameter | Detected Configuration |
| :--- | :--- |
| **Hostname / Vendor** | `S124FNTF22015354` / `FortiSwitch (FortiSwitchOS)` |
| **AAA / TACACS+ / RADIUS** | `aaa new-model`: `False`, External AAA: `False` |
| **SSH / HTTP / Password Enc** | `SSHv2`: `True`, `HTTP`: `False`, `HTTPS`: `True`, `svc-pw-enc`: `False` |
| **SNMP** | v1/v2c communities: `0` | SNMPv3 users: `0` |
| **STP & L2 Protections** | Mode: `Enabled`, BPDU Guard Def: `False`, DHCP Snooping: `False`, DAI: `False` |
| **NTP / Syslog** | NTP servers: `ntp1.fortinet.net, ntp2.fortinet.net` | Syslog: `192.168.9.208` |

---

## 3. CIS Benchmark Comparison — CIS Fortinet Benchmark & L2 Switch Baseline (FortiSwitchOS)

**Compliance Score**: **39%** (`3` Pass, `5` Partial, `6` Fail, `0` N/A out of `14` controls)

| Control ID | Section | Level | CIS Requirement | Current Switch Config | Status | Remediation |
| :--- | :--- | :-: | :--- | :--- | :-: | :--- |
| `CIS-1.1` | 1. Network & DNS | L1 | Ensure internal DNS servers are configured | Primary=208.91.112.53, Secondary=208.91.112.52 | **PASS** | Point `config system dns` to redundant internal DNS servers. |
| `CIS-1.2` | 1. Management Plane | L1 | Disable cleartext HTTP & Telnet on management interfaces | HTTP & Telnet disabled on all `system interface` entries | **PASS** | Remove `http` and `telnet` from `allowaccess` on all system interfaces. |
| `CIS-1.3` | 1. Management Plane | L1 | Restrict administrator logins using trusted hosts | 2/2 admin(s) lack `trusthost` | **FAIL** | Configure `set trusthost1..N` on every `system admin` account. |
| `CIS-2.1` | 2. System Hardening | L1 | Enable pre-login / post-login legal warning banners | pre-login=disable, post-login=disable | **FAIL** | Enable `pre-login-banner` with an authorized-use notice. |
| `CIS-2.2` | 2. System Hardening | L1 | Enforce admin idle timeout <= 15m and TLS 1.2/1.3 only | `admintimeout`=5m, SSL versions=`tlsv1-1 tlsv1-2 tlsv1-3` | **PARTIAL** | Set `admintimeout 10` and `set admin-https-ssl-versions tlsv1-2 tlsv1-3`. |
| `CIS-2.3` | 2. System Hardening | L1 | Enable admin lockout threshold, strong-crypto & disable SSHv1 | lockout=3, ssh-v1=disable, strong-crypto=enable | **PASS** | Set `admin-lockout-threshold 3`, `admin-ssh-v1 disable`, `strong-crypto enable`. |
| `CIS-2.4` | 2. Auth & AAA | L1 | Enable local password complexity policy | status=not configured | **FAIL** | Enable `config system password-policy` with complexity and length >= 12. |
| `CIS-2.5` | 2. Auth & AAA | L2 | Integrate centralized AAA (TACACS+ / RADIUS / LDAP) | Local authentication only (no TACACS+/RADIUS/LDAP) | **FAIL** | Configure `config user tacacs+` or `config user radius` with MFA. |
| `CIS-3.1` | 3. SNMP | L1 | Disable SNMPv1/v2c communities and require SNMPv3 authPriv | SNMP=disabled, v1/v2c communities=1, v3 users=0 | **PARTIAL** | Remove all `config system snmp community` entries; use SNMPv3 `authPriv` if needed. |
| `CIS-4.1` | 4. Time & Logging | L1 | Configure authenticated enterprise NTP synchronization | ntpsync=True, auth=False, servers=ntp1.fortinet.net, ntp2.fortinet.net | **PARTIAL** | Enable `set authentication enable` in `config system ntp` with internal NTP servers. |
| `CIS-4.2` | 4. Time & Logging | L1 | Forward encrypted unthrottled Syslog to SIEM | enabled=True, server=192.168.9.208, mode=udp, enc=disable, filter=alert | **PARTIAL** | Set `mode reliable`, `enc-algorithm high`, and `config log syslogd filter` `severity information`. |
| `CIS-5.1` | 5. L2 Switch Security | L1 | Eliminate default VLAN 1 access/native ports & prune trunks | VLAN-1 ports=26, unpruned trunks=1 | **FAIL** | Move active ports off VLAN 1, shut unused ports, and prune `allowed-vlans` on trunks. |
| `CIS-5.2` | 5. L2 Switch Security | L1 | Enable STP with BPDU Guard on edge ports & Root Guard on uplinks | STP=enabled, missing BPDU Guard=27/27, Root Guard=No | **PARTIAL** | Enable `stp-bpdu-guard enabled` on access ports and `stp-root-guard enabled` on trunks. |
| `CIS-5.3` | 5. L2 Switch Security | L2 | Enable first-hop L2 defenses (DHCP Snooping, Port Security, Storm Control) | DHCP trust ports=0, no port-sec=27/27, storm-control=0/28 ports | **FAIL** | Configure `dhcp-snooping`, `port-security` (802.1X/MAC limit), and `storm-control`. |

---

## 4. Detailed Security Findings

### Critical Findings (1)

#### [C1] Management Plane Exposure (Cleartext HTTP/Telnet, Unrestricted Admins or Excessive Timeout)
* **Location**: System Interface / Admin (line 5)
* **Evidence**:
  * Admin account(s) have **no `trusthost` IP restriction**: `admin` (profile `super_admin`), `tsadmin` (profile `super_admin`).
  * `admin-https-ssl-versions` permits deprecated TLS/SSL: `tlsv1-1 tlsv1-2 tlsv1-3`.
* **Impact**: Cleartext HTTP/Telnet exposes admin credentials on the wire; admin accounts without `trusthost` allow login attempts from any reachable subnet.
* **Remediation**:
  * Remove `http` and `telnet` from `allowaccess` on all system/SVI interfaces; permit `https` and `ssh` only.
  * Configure `set trusthost1..N` on every admin account restricting access to management jump hosts/NMS.
  * Set `admintimeout` to `10` minutes and restrict `admin-https-ssl-versions` to `tlsv1-2 tlsv1-3`.

### High Findings (4)

#### [H1] Missing Password Complexity Policy and/or Centralized AAA (TACACS+/RADIUS)
* **Location**: Password Policy / User Auth (line 1)
* **Evidence**:
  * `config system password-policy` is disabled or not configured.
  * No centralized TACACS+, RADIUS, or LDAP server configured (`config user tacacs+` / `radius`).
* **Impact**: Without an enforced password policy and centralized AAA, admins rely on static local passwords without complexity enforcement, central revocation, or MFA.
* **Remediation**:
  * Enable `config system password-policy` (`set status enable`, `set minimum-length 12`, upper/lower/number/special requirements).
  * Integrate switch administration with centralized TACACS+ or RADIUS with MFA.

#### [H2] Layer 2 VLAN Hopping Risks (Default VLAN 1 & Unpruned Trunks)
* **Location**: Switch Interfaces (line 262)
* **Evidence**:
  * 26 active switchport(s) use **default VLAN 1** as access or native VLAN: `port1, port2, port3, port4, port5, port6, port7, port8, port9, port12`.
  * 1 trunk port(s) allow all VLANs (`all`/`1-4094` or unpruned): `port9`.
* **Impact**: Using default VLAN 1 on active/native ports and allowing all VLANs across trunks increases lateral blast radius and enables 802.1Q VLAN-hopping attacks.
* **Remediation**:
  * Assign a dedicated unused native VLAN (e.g., VLAN 999) on trunk ports and move access ports off VLAN 1.
  * Prune `allowed-vlans` on every trunk to only required VLAN IDs.

#### [H3] Spanning Tree Protocol (STP) Loop & Root-Hijack Risks
* **Location**: STP Settings (line 363)
* **Evidence**:
  * 27/27 access port(s) lack `stp-bpdu-guard enabled`.
  * No ports have `stp-root-guard enabled` configured.
* **Impact**: Disabling STP or omitting BPDU Guard/Root Guard allows rogue switches or loops on edge ports to crash the L2 broadcast domain or hijack the STP root bridge.
* **Remediation**:
  * Keep global STP enabled and never set `stp-state disabled` on user/edge ports.
  * Enable `set stp-bpdu-guard enabled` on all edge/access ports and `set stp-root-guard enabled` on downstream links.

#### [H4] Missing First-Hop L2 Defenses (DHCP Snooping, Port Security & Storm Control)
* **Location**: Switch Ports / Global L2
* **Evidence**:
  * No switchports configure `dhcp-snooping` (no trusted uplink / untrusted edge separation detected).
  * 27 access port(s) lack `port-security` (802.1X / MAC auth / MAC limit).
  * Global `config switch storm-control` is disabled and 28 port(s) lack per-port storm-control.
* **Impact**: Absence of DHCP snooping, port-security, and storm-control exposes the switching fabric to rogue DHCP spoofing, CAM exhaustion, and broadcast storms.
* **Remediation**:
  * Enable DHCP snooping (`untrusted` on access ports, `trusted` on uplinks) and Dynamic ARP Inspection on access VLANs.
  * Configure `port-security` (802.1X or static/sticky MAC limits) and enable `storm-control` thresholds.

### Medium Findings (1)

#### [M1] Time Synchronization (NTP) & Centralized Syslog Telemetry Gaps
* **Location**: NTP / Syslog (line 814)
* **Evidence**:
  * NTP synchronization uses unauthenticated NTP (`set authentication disable`, servers: `ntp1.fortinet.net, ntp2.fortinet.net`).
  * Syslog server `192.168.9.208` sends logs unencrypted (`mode=udp`, `enc-algorithm: disable`).
  * `config log syslogd filter` restricts forwarding to `severity alert`, dropping warning/notice/informational security and link events.
* **Impact**: Without authenticated NTP sync and unthrottled encrypted remote syslog, security events, link flaps, and login audits lack reliable timestamps or complete off-box retention.
* **Remediation**:
  * Enable authenticated internal NTP (`config system ntp` with `set ntpsync enable` and `set authentication enable`).
  * Enable `config log syslogd setting` with reliable TLS transport (`set mode reliable`, `set enc-algorithm high`) and set `config log syslogd filter` `severity` to `information`.

### Low Findings (1)

#### [L1] Switch Hygiene (Missing Login Banner, Residual SNMP/Encryption Settings or Port Descriptions)
* **Location**: Global / Physical Ports
* **Evidence**:
  * Neither `pre-login-banner` nor `post-login-banner` is enabled in `config system global`.
  * `private-data-encryption` is `disable` in `config system global`.
  * SNMP service is disabled, but default/residual v1/v2c community entry remains configured (`public`).
  * 20/28 active switchport(s) lack a `description`.
  * Active SPAN/port-mirror session(s) detected: `SOC_IDS` (verify authorized IDS/monitoring scope).
* **Impact**: Missing login banners weaken legal notice posture, residual default SNMP communities risk accidental exposure if SNMP is enabled, and undocumented ports slow incident response.
* **Remediation**:
  * Enable `pre-login-banner` with authorized-use notice, enable `private-data-encryption`, remove unused `public` SNMP communities, and document/shut unused ports.

---

## 5. Interface & Port Security Matrix

| Interface | Status | Mode / VLAN | IP / Description | L2 Security Controls |
| :--- | :-: | :--- | :--- | :--- |
| `sys:internal` | Active | `svi/mgmt` | `192.168.9.175 255.255.255.0` | `NoNeg` |
| `port1` | Active | `access` | `—` | `NoNeg` |
| `port2` | Active | `access` | `—` | `NoNeg` |
| `port3` | Active | `access` | `—` | `NoNeg` |
| `port4` | Active | `access` | `—` | `NoNeg` |
| `port5` | Active | `access` | `—` | `NoNeg` |
| `port6` | Active | `access` | `—` | `NoNeg` |
| `port7` | Active | `access` | `—` | `NoNeg` |
| `port8` | Active | `access` | `—` | `NoNeg` |
| `port9` | Active | `trunk (Native 1, Allow 1-4094)` | `—` | `NoNeg` |
| `port10` | Active | `access (VLAN 101)` | `—` | `NoNeg` |
| `port11` | Active | `access (VLAN 100)` | `—` | `NoNeg` |
| `port12` | Active | `access` | `—` | `NoNeg` |
| `port13` | Active | `access` | `—` | `NoNeg` |
| `port14` | Active | `access` | `—` | `NoNeg` |
| `port15` | Active | `access` | `—` | `NoNeg` |
| `port16` | Active | `access` | `—` | `NoNeg` |
| `port17` | Active | `access` | `—` | `NoNeg` |
| `port18` | Active | `access` | `—` | `NoNeg` |
| `port19` | Active | `access` | `—` | `NoNeg` |
| `port20` | Active | `access` | `—` | `NoNeg` |
| `port21` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port22` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port23` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port24` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port25` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port26` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port27` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `port28` | Active | `access` | `FortiLink Auto-ISL` | `NoNeg` |
| `internal` | Active | `internal-cpu` | `Internal Switch CPU Port` | `NoNeg` |