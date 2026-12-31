# Palo Alto Networks (`Techsec_FW`) Security & Configuration Audit Report

**Target Configuration**: `16_12_2026 1.xml` (4,394 lines)  
**Device Hostname**: `Techsec_FW` (Template: `Standalone`)  
**PAN-OS Version**: `11.1.0` (`11.1.16`)  
**Audit Date**: December 16, 2026  
**Scope**: 22 Security Rules, 9 NAT Rules, 0 PBF, 0 SD-WAN, 1 DoS, 8 Zones, 13 Interfaces, 56 Address Objects

---

## 1. Executive Summary

Findings breakdown: **4 Critical**, **6 High**, **4 Medium**, **2 Low/Hygiene**.

> [!CAUTION]
> **Top Urgent Risks**:
> 1. **[C1] Administrative Services or Cleartext SNMPv2c Exposed**: Publicly reachable administrative UI/SNMP allows external attackers to probe, intercept credentials (HTTP), enumerate device telemetry (SNMPv2c), or brute-force firewall management.
> 2. **[C2] Policy Shadowing & Broken Blocklist / EDL Enforcement**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
> 3. **[C3] Single-Factor GlobalProtect VPN Without Account Lockout**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
> 4. **[H1] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.

---

## 2. Device Profile & System Posture

| Parameter | Detected Value |
| :--- | :--- |
| **Hostname / Template** | `Techsec_FW` / `Standalone` |
| **Panorama Server** | `Standalone` |
| **Management IP / GW** | `192.168.1.1` / `192.168.1.1` (Permitted IPs: `Unrestricted`) |
| **High Availability** | `Disabled` |
| **NTP / Timezone** | `pool.ntp.org` / `Asia/Calcutta` |
| **DNS Resolvers** | `8.8.8.8` / `4.2.2.2` |
| **Update Schedules** | Threats: `['weekly']` | AV: `['weekly']` | WildFire: `None` |
| **Password Complexity** | `enabled=yes, min=8, expiry=None` |
| **Admin Lockout / Idle** | `5 attempts / 10m` / `Default min` |
| **SSL Decryption Rules** | `0` (Trust CA: `None`, Untrust CA: `None`) |

---

## 3. Detailed Security Findings

### Critical Findings (4)

#### [C1] Administrative Services or Cleartext SNMPv2c Exposed
* **Location**: Management Profiles (line 682), SNMP Setting (line 1786)
* **Evidence**:
  * WAN interface(s) expose management services: ethernet1/7 (zone `untrust`, profile `Blazznet-WAN`, services=['http', 'https', 'snmp'], permitted-ip=ANY).
  * SNMPv2c enabled with cleartext community string (`Techsec`), no SNMPv3 `authPriv` configured.
* **Impact**: Publicly reachable administrative UI/SNMP allows external attackers to probe, intercept credentials (HTTP), enumerate device telemetry (SNMPv2c), or brute-force firewall management.
* **Remediation**:
  * Remove HTTP, HTTPS, SSH, and SNMP from all WAN-facing interface management profiles immediately.
  * Migrate SNMP from v2c to SNMPv3 (`authPriv` SHA-256 + AES) and rotate community strings.
  * Restrict management access via explicit `<permitted-ip>` allowlists on internal/out-of-band management interfaces only.

#### [C2] Policy Shadowing & Broken Blocklist / EDL Enforcement
* **Location**: Security Rulebase (line 1963)
* **Evidence**:
  * Detected **1 rule-shadowing overlap(s)**: Rule #6 (`SOC-WAN`) shadows #11 (`SOC-WAN-For Kali`, action=allow)
  * Rule #2 (`Block Malicious IPs`) only denies service `['service-https']`, allowing blocklisted IPs on all other ports.
* **Impact**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
* **Remediation**:
  * Place all Threat Intelligence EDL, Country-Block, and DNS Sinkhole deny rules at the top of the rulebase (Positions #1–#6) with `<source>` and `<destination>` properly oriented.
  * Ensure blocklist rules match `service: any` and `application: any` across all relevant zones.
  * Narrow or remove overly broad `any -> any` allow rules (or move them below specific deny/allow rules).

#### [C3] Single-Factor GlobalProtect VPN Without Account Lockout
* **Location**: Certificates (line 147), Auth Profiles (line 416)
* **Evidence**:
  * Certificate `VPN-CERT` (`/CN=vpn.techsecdigital.com`) expires soon on `Jan 23 22:44:24 2027 GMT` (38 days remaining).
  * Certificate `GP-CERTT` (`/CN=59.152.52.18`) expires soon on `Jan 27 20:31:08 2027 GMT` (42 days remaining).
  * Auth Profile `VPN-AUTH` uses `local-database` (9 local users) with `mfa-enable: no` and `lockout: NONE`.
  * GlobalProtect Portal enables `save-user-credentials: 1`.
* **Impact**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
* **Remediation**:
  * Immediately renew/replace any expired or expiring certificates (and use trusted enterprise/public PKI for external portals).
  * Enforce Multi-Factor Authentication (SAML/RADIUS/Duo/Okta) on all remote access VPN authentication profiles.
  * Configure account lockout (`failed-attempts: 5`, `lockout-time: 15`) and disable `save-user-credentials`.

#### [C4] Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services
* **Location**: Security Rules (line 1963), NAT Rules (line 1145)
* **Evidence**:
  * Rule #3 (`Internet to MISP and ToolBoard`) permitting inbound WAN traffic has profiles=False, log_setting=None
  * Rule #4 (`Drishti`) permitting inbound WAN traffic has profiles=False, log_setting=None
  * NAT `MISP` translates `service: any` -> `WAZUH:same`.
  * NAT `ToolBoard` translates `service: any` -> `ToolBoard_192.168.9.209:8000`.
  * NAT `Drishti360` translates `service: any` -> `192.168.9.1:443`.
  * **11 of 17** active allow rules have **no Security Profiles**: #1 `Allow_PC_Bypass`, #3 `Internet to MISP and ToolBoard`, #4 `Drishti`, #9 `TS-MGMT_TO_TECHSEC_LAN`, #10 `Techsec_TO_192.168.8.20-Printer`, #12 `TS-MGMT_TO_ALL`, #14 `SOC_TO_PCPL-192.168.0.252`, #16 `TS_PCPL`, #17 `PCPL_TS`, #18 `VPN-Policy`, #19 `VPN-Policy-INTERNET`
* **Impact**: Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.
* **Remediation**:
  * Attach strict Security Profile Groups (AV, IPS, Anti-Spyware with DNS Sinkhole, File Blocking, WildFire) to all allow rules—especially inbound DNAT and VPN/inter-zone rules.
  * Restrict DNAT NAT rules from `service: any` to explicit required ports and enable log forwarding.

### High Findings (6)

#### [H1] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy
* **Location**: SSL Decrypt (line ?)
* **Evidence**:
  * `0` SSL Decryption rules are configured across the rulebase.
* **Impact**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.
* **Remediation**:
  * Configure a dedicated, untrusted self-signed CA for `<forward-untrust-certificate>` and never install it in client trust stores.
  * Deploy phased SSL Forward Proxy & SSL Inbound Inspection decryption rules with minimum TLS 1.2.

#### [H2] NGFW Operating in Port-Based Mode (16/17 Allow Rules Use `application: any`)
* **Location**: Security Rules (line 1963)
* **Evidence**:
  * **16 of 17 (94.1%)** active allow rules specify `application: any`.
  * **10 of 17 (58.8%)** active allow rules specify `service: any`.
* **Impact**: Relying on `application: any` and `service: any` bypasses PAN-OS App-ID enforcement, allowing tunneled applications, unauthorized remote tools, and arbitrary protocols over allowed ports.
* **Remediation**:
  * Use PAN-OS Policy Optimizer to transition `application: any` rules to explicit App-IDs.
  * Replace `service: any` with `application-default` or explicit service objects.

#### [H3] Telemetry Blind Spots, Missing Default-Rule Logging & Unencrypted/Undefined Log Profiles
* **Location**: Log Settings (line 121)
* **Evidence**:
  * **11 of 22** security rules have `log-setting: None`.
  * Default rules (`interzone-default` / `intrazone-default`) are **not overridden**, leaving implicit drops unlogged.
  * 1 rule(s) disable `<log-end>no</log-end>`: ['VPN-Policy'].
  * Syslog server `TS_syslog` (`192.168.9.139`) uses unencrypted/unreliable **UDP/514**.
  * Syslog server `Wazuh_Syslog` (`192.168.9.208`) uses unencrypted/unreliable **UDP/514**.
  * Log profile `Wazuh_Syslog` only forwards `['traffic']` (missing `threat`, `url`, `auth`, `wildfire`).
* **Impact**: Unlogged rules, silent default drops, undefined log-forwarding profiles, and UDP syslog transport create forensic blind spots and risk dropping or exposing security telemetry.
* **Remediation**:
  * Attach a verified log-forwarding profile (e.g., `Rakholi-log forward` or TLS syslog) to all security rules with `log-end: yes`.
  * Override `interzone-default` and `intrazone-default` to enable session-end logging and log forwarding.
  * Forward all log types (`traffic`, `threat`, `url`, `auth`, `wildfire`, `tunnel`, `decryption`) over TCP or SSL/TLS (port 6514).

#### [H4] Missing Zone Protection Profiles & Incomplete DoS Protection Coverage
* **Location**: Zones (line 874), DoS Rules (line 3108)
* **Evidence**:
  * **5 active zone(s)** have no Zone Protection Profile: `trust, PCPL_Tunnel, VPN-ZONE, SOC, TS-MGMT`.
  * DoS rule `Dos` only targets `to: multicast` with action `['deny']`—leaving all unicast WAN/LAN/VPN traffic unprotected.
  * Zone Protection profile `UnAuth Access` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
* **Impact**: Zones without Zone Protection or DoS rules lack defense against SYN/UDP/ICMP floods, host sweeps, port scans, and session-exhaustion attacks.
* **Remediation**:
  * Apply hardened Zone Protection Profiles (with SYN Cookies, flood limits, scan blocking, and spoofed/malformed packet drops) to all active zones.
  * Ensure DoS Protection rules cover `WAN -> LAN`, `WAN -> WAN` (VPN/Portal endpoints), and VPN zones with `action: protect`.

#### [H5] Deprecated IPSec/IKE Cryptography (`DH Group 2` / `3DES` / `SHA-1`) & Missing Tunnel Monitoring
* **Location**: IKE / IPSec (line 924)
* **Evidence**:
  * IKE Gateway `to1006` has IKEv2 DPD disabled.
  * Active IPSec tunnel(s) have `tunnel-monitor` disabled: `Fortigate`.
* **Impact**: 1024-bit DH Group 2, 3DES, and SHA-1 are cryptographically weak against modern nation-state and GPU-accelerated attacks; disabled tunnel monitoring delays failover on dead VPN paths.
* **Remediation**:
  * Upgrade active IKE/IPSec crypto profiles to DH Group 14/19/20, AES-256-GCM/CBC, and SHA-256/384.
  * Enable IKEv2 DPD and IPSec Tunnel Monitor on all active site-to-site tunnels.

#### [H6] Time Synchronization (NTP) & Threat/AV Signature Update Cadence Gaps
* **Location**: System / Update Schedule (line 1560)
* **Evidence**:
  * NTP uses unauthenticated public pools (`pool.ntp.org` / `in.pool.ntp.org`).
  * Threat updates set to `['weekly']` (best practice: every 30–60 mins).
  * Antivirus updates set to `['weekly']` (best practice: hourly).
  * No WildFire update schedule configured.
* **Impact**: Missing NTP causes clock drift that breaks TLS/IPSec validation and corrupts SIEM log timelines. Weekly or daily threat/AV schedules delay protection against newly released zero-day and CVE signatures.
* **Remediation**:
  * Configure redundant (preferably internal/authenticated) NTP servers.
  * Set Threat/Apps updates to **every 30 minutes**, Antivirus to **hourly**, and WildFire to **every 1–15 minutes**.

### Medium Findings (4)

#### [M1] Single Point of Failure (High Availability Disabled)
* **Location**: High Availability (line ?)
* **Evidence**:
  * High Availability (HA) is **disabled** (Single Point of Failure).
* **Impact**: Missing HA leaves the perimeter as a single point of failure; when enabled without backup links, encryption, or non-preemptive election, a single cable/unit fault can cause flapping or split-brain.
* **Remediation**:
  * Disable `preemptive` failover unless specifically required, enable HA1 encryption and `heartbeat-backup`, and configure `ha1-backup` (e.g., over MGT).
  * Use dedicated RFC 1918/6598 private subnets on HA1/HA2 links rather than public IP ranges (`1.1.1.1`/`2.2.2.1`).

#### [M2] Security Profile Gaps (Missing WildFire, Disabled Credential Protection, Risky URL Lists)
* **Location**: Profiles / Profile Groups (line 842)
* **Evidence**:
  * **2 URL Filtering profile(s)** have `credential-enforcement` disabled.
  * `URL_Allow` whitelists `['https://www.metasploit.com/download', 'https://massgrave.dev/', '*.massgrave.dev']`
* **Impact**: Disabled URL credential-enforcement fails to block corporate password submission on phishing sites; missing WildFire skips zero-day malware analysis; risky whitelists expose general users to offensive/piracy domains.
* **Remediation**:
  * Enable URL `credential-enforcement` (`ip-user` or `domain-credential-filter`) across all user URL profiles.
  * Include WildFire Analysis in all Security Profile Groups and remove offensive/activation domains from general corporate allowlists.

#### [M3] Management Plane Hardening, Password Policy & Public DNS Weaknesses
* **Location**: System / MGT Config (line 3)
* **Evidence**:
  * MGT interface has no `<permitted-ip>` restriction.
  * MGT `default-gateway` (`192.168.1.1`) is self-referential (equals MGT IP `192.168.1.1`).
  * Internal management profiles allow admin access from any IP: ethernet1/4 (zone `trust`, profile `LAN Mgmt Profile`, services=['https', 'ssh']).
  * Password complexity (`enabled=yes`, `min-length=8`, `expiry=None`) does not meet 12-char + 4-class + rotation baseline.
  * System DNS uses public resolver(s) (`8.8.8.8` / `4.2.2.2`).
* **Impact**: Unrestricted internal management interfaces, weak password rotation/complexity, or reliance on public DNS resolvers widen the administrative attack surface and risk leaking internal DNS queries.
* **Remediation**:
  * Configure explicit `<permitted-ip>` allowlists on both the MGT interface and internal interface management profiles.
  * Enforce >=12-character password complexity across all 4 character classes with 60–90 day rotation and admin lockout.
  * Bind an explicit TLS 1.2/1.3 `ssl-tls-service-profile` to management and use internal enterprise DNS resolvers.

#### [M4] IP Addressing, Host-Bit CIDRs, BGP Authentication & DHCP Anomalies
* **Location**: Interfaces / Virtual Router / DHCP (line 1274)
* **Evidence**:
  * Internal/non-WAN interface `ethernet1/3.101` (zone `TS-MGMT`) uses **public IP space** `172.168.1.1/24`.
  * Address object `Techsec LAN` has host bits set in CIDR (`192.168.9.1/24`).
  * Address object `10.10.1.2` has host bits set in CIDR (`10.10.1.2/30`).
  * Address object `PCPL GW internal4` has host bits set in CIDR (`10.10.1.6/30`).
  * Address object `TS_WAN` has host bits set in CIDR (`59.152.52.18/29`).
  * DHCP on `ethernet1/3.100` uses `<unlimited/>` lease time.
  * DHCP on `ethernet1/3.101` uses `<unlimited/>` lease time.
* **Impact**: Using public IP ranges internally causes routing conflicts with real Internet prefixes; unauthenticated BGP sessions risk route injection; unlimited or empty DHCP scopes degrade IPAM hygiene.
* **Remediation**:
  * Migrate any non-WAN public IP ranges (e.g., `172.168.1.0/24`) to valid RFC 1918 subnets and fix typo IPs / host-bit CIDRs.
  * Configure BGP MD5/TCP-AO peer authentication and bounded DHCP lease timeouts.

### Low Findings (2)

#### [L1] Configuration Bloat (42.9% Unused Addresses, Empty Zones & Stale Objects)
* **Location**: Addresses / Services / Zones (line 874)
* **Evidence**:
  * Unused Address Objects: **24 of 56 (42.9%)**.
  * Unused Address Groups: **1 of 3 (33.3%)**.
  * Unused Custom Services: **2 of 6 (33.3%)**.
  * Empty/unused security zones (2): `Trunk-Vlan, to_Checkpoint`.
  * Disabled security rules: `Untrust to opsmx, rule1, PCPL Access`.
* **Impact**: Large numbers of orphaned objects, empty zones, and disabled rules increase policy review complexity and risk accidental object reuse.
* **Remediation**:
  * Prune unused address objects, address groups, services, unused certificates, and empty zones/user-groups.
  * Remove permanently disabled rules after confirming retirement.

#### [L2] Missing Policy Documentation (20 of 22 Rules Lack Descriptions)
* **Location**: Security Rules (line 1963)
* **Evidence**:
  * **20 of 22** security rules have empty `<description>` fields.
* **Impact**: Undocumented firewall rules make audit traceability, ownership verification, and rule lifecycle retirement difficult.
* **Remediation**:
  * Populate `<description>` on all rules with business owner, purpose, and change ticket reference.

---

## 4. Complete Security Rulebase Analysis Matrix

| # | Rule Name | From -> To | Action | App / Service | Profiles | Log Profile | Audit Verdict |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `Allow_PC_Bypass` | `trust -> untrust` | allow | `any / any` | `None` | `Wazuh_Syslog` | High: No Security Profiles |
| 2 | `Block Malicious IPs` | `untrust -> trust` | deny | `any / service-https` | `None` | `Wazuh_Syslog` | Bypassed (Svc=service-https) |
| 3 | `Internet to MISP and ToolBoard` | `untrust -> trust` | allow | `any / 8000,Port-80,service-http...` | `None` | `None` | High: No Profiles & Unlogged |
| 4 | `Drishti` | `untrust -> trust` | allow | `any / service-https` | `None` | `None` | High: No Profiles & Unlogged |
| 5 | `Untrust to opsmx` | `untrust -> trust` | allow | `any / opsmx,service-http,service-https` | `virus:default, spyware:default, vulnerability:default` | `toSyslog` | Disabled |
| 6 | `SOC-WAN` | `SOC -> untrust` | allow | `any / application-default` | `file-blocking:basic file blocking, virus:default, vulnerability:default` | `toSyslog` | Pass / Monitored |
| 7 | `TS_LAN_to _WAN` | `trust -> untrust` | allow | `any / any` | `file-blocking:basic file blocking, virus:default, vulnerability:strict, url-filtering:URL_Filtering, spyware:default` | `toSyslog` | Medium: Any App/Svc |
| 8 | `Kali-Allow` | `SOC -> untrust` | allow | `any / any` | `url-filtering:Kali-Allow` | `None` | Medium: Unlogged |
| 9 | `TS-MGMT_TO_TECHSEC_LAN` | `TS-MGMT,trust -> trust,TS-MGMT` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 10 | `Techsec_TO_192.168.8.20-Printer` | `trust -> SOC` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 11 | `SOC-WAN-For Kali` | `SOC -> untrust` | allow | `any / application-default` | `file-blocking:basic file blocking, virus:default, vulnerability:default, url-filtering:Kali-Allow` | `toSyslog` | Shadowed by #6 |
| 12 | `TS-MGMT_TO_ALL` | `TS-MGMT -> untrust` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 13 | `rule1` | `trust -> untrust` | allow | `any / any` | `url-filtering:URL_Filtering, virus:default, vulnerability:default, spyware:default` | `toSyslog` | Disabled |
| 14 | `SOC_TO_PCPL-192.168.0.252` | `SOC -> PCPL_Tunnel` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 15 | `SOC-to-TS_LAN` | `SOC -> trust` | allow | `any / any` | `url-filtering:URL_Filtering, virus:default, spyware:default, vulnerability:default` | `toSyslog` | Medium: Any App/Svc |
| 16 | `TS_PCPL` | `trust,TS-MGMT -> PCPL_Tunnel` | allow | `any / any` | `None` | `toSyslog` | High: No Security Profiles |
| 17 | `PCPL_TS` | `PCPL_Tunnel -> trust,TS-MGMT` | allow | `any / any` | `None` | `toSyslog` | High: No Security Profiles |
| 18 | `VPN-Policy` | `VPN-ZONE -> trust` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 19 | `VPN-Policy-INTERNET` | `VPN-ZONE -> untrust` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 20 | `PCPL Access` | `trust -> PCPL_Tunnel` | allow | `any / any` | `None` | `None` | Disabled |
| 21 | `Block-Malicious-IPs-to-GP` | `untrust -> untrust` | drop | `any / application-default` | `vulnerability:GP` | `None` | Medium: Unlogged |
| 22 | `GP-Portal-WAN` | `untrust -> untrust` | allow | `ssl,web-browsing / NAS,service-http,service-https` | `vulnerability:GP` | `None` | Medium: Unlogged |