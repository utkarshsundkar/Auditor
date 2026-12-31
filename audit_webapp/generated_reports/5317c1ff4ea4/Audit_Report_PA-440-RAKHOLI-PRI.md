# Palo Alto Networks (`PA-440-RAKHOLI-PRI`) Security & Configuration Audit Report

**Target Configuration**: `merged-running-config.xml` (22,587 lines)  
**Device Hostname**: `PA-440-RAKHOLI-PRI` (Template: `PA-440-RAKHOLI-PRI`)  
**PAN-OS Version**: `11.1.0`  
**Audit Date**: December 09, 2026  
**Scope**: 46 Security Rules, 24 NAT Rules, 0 PBF, 2 SD-WAN, 0 DoS, 13 Zones, 31 Interfaces, 1015 Address Objects

---

## 1. Executive Summary

Findings breakdown: **2 Critical**, **7 High**, **4 Medium**, **2 Low/Hygiene**.

> [!CAUTION]
> **Top Urgent Risks**:
> 1. **[C1] Policy Shadowing & Broken Blocklist / EDL Enforcement**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
> 2. **[C2] Expired TLS/VPN Certificates and Single-Factor GlobalProtect Without Lockout**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
> 3. **[H1] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.
> 4. **[H2] Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services**: Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.

---

## 2. Device Profile & System Posture

| Parameter | Detected Value |
| :--- | :--- |
| **Hostname / Template** | `PA-440-RAKHOLI-PRI` / `PA-440-RAKHOLI-PRI` |
| **Panorama Server** | `202.71.31.184` |
| **Management IP / GW** | `10.0.0.217` / `10.0.0.8` (Permitted IPs: `Unrestricted`) |
| **High Availability** | `Enabled (Active/Passive, Preemptive=True)` |
| **NTP / Timezone** | `0.asia.pool.ntp.org` / `Asia/Calcutta` |
| **DNS Resolvers** | `8.8.8.8` / `4.2.2.2` |
| **Update Schedules** | Threats: `['daily']` | AV: `['daily']` | WildFire: `['every-15-mins']` |
| **Password Complexity** | `enabled=yes, min=12, expiry=60` |
| **Admin Lockout / Idle** | `5 attempts / 30m` / `10 min` |
| **SSL Decryption Rules** | `0` (Trust CA: `None`, Untrust CA: `None`) |

---

## 3. Detailed Security Findings

### Critical Findings (2)

#### [C1] Policy Shadowing & Broken Blocklist / EDL Enforcement
* **Location**: Security Rulebase (line 4720)
* **Evidence**:
  * Detected **3 rule-shadowing overlap(s)**: Rule #13 (`Vpn_test`) shadows #19 (`Vpn_Lan_GoogleCloud`, action=allow); Rule #14 (`Vpn_test-1`) shadows #18 (`Lan-Vpn_GoogleCloud`, action=allow); Rule #14 (`Vpn_test-1`) shadows #19 (`Vpn_Lan_GoogleCloud`, action=allow)
  * Rule #6 (`QUIC-APP-BLOCK`) only denies service `['UDP-443 and 80']`, allowing blocklisted IPs on all other ports.
  * Rule #7 (`EDL_Block_LIST_Inbound`) places blocklist `['Malicious-IP-Block', 'panw-bulletproof-ip-list', 'panw-highrisk-ip-list', 'panw-known-ip-list']` in `<destination>` while `<source>` is `any`, failing to block inbound attackers.
  * Rule #31 (`Anydesk_Block-1`) only denies service `['tcp_6568']`, allowing blocklisted IPs on all other ports.
* **Impact**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
* **Remediation**:
  * Place all Threat Intelligence EDL, Country-Block, and DNS Sinkhole deny rules at the top of the rulebase (Positions #1–#6) with `<source>` and `<destination>` properly oriented.
  * Ensure blocklist rules match `service: any` and `application: any` across all relevant zones.
  * Narrow or remove overly broad `any -> any` allow rules (or move them below specific deny/allow rules).

#### [C2] Expired TLS/VPN Certificates and Single-Factor GlobalProtect Without Lockout
* **Location**: Certificates (line 17313), Auth Profiles (line 3038)
* **Evidence**:
  * Certificate `SSL_Decryption_218_GW` (`/C=IN/ST=Diu-Daman/L=Silvassa/O=Bhilosa/CN=10.0.0.218`) **EXPIRED** on `Mar  7 07:19:46 2025 GMT` (643 days ago).
  * Certificate `SSL_Decryption_217_GW` (`/C=IN/ST=Diu-Daman/L=Silvassa/O=Bhilosa/CN=10.0.0.217`) **EXPIRED** on `Mar  7 07:20:07 2025 GMT` (643 days ago).
  * Certificate `Captive_Portal_217` (`/CN=10.0.0.217`) **EXPIRED** on `Mar  7 07:20:28 2025 GMT` (643 days ago).
  * Certificate `GP_Capture` (`C = IN, ST = Diu-Daman, L = Silvassa, O = Bhilosa, CN = 202.71.30.143`) **EXPIRED** on `Mar  6 17:06:14 2026 GMT` (278 days ago).
  * Certificate `Capitive_portal_218` (`C = IN, ST = Diu-Daman, L = Silvassa, O = Bhilosa, CN = 10.0.0.218`) **EXPIRED** on `Mar  6 16:50:57 2026 GMT` (278 days ago).
  * Auth Profile `LOCAL` uses `local-database` (45 local users) with `mfa-enable: no` and `lockout: NONE`.
  * GlobalProtect Portal enables `save-user-credentials: 1`.
* **Impact**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
* **Remediation**:
  * Immediately renew/replace any expired or expiring certificates (and use trusted enterprise/public PKI for external portals).
  * Enforce Multi-Factor Authentication (SAML/RADIUS/Duo/Okta) on all remote access VPN authentication profiles.
  * Configure account lockout (`failed-attempts: 5`, `lockout-time: 15`) and disable `save-user-credentials`.

### High Findings (7)

#### [H1] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy
* **Location**: SSL Decrypt (line 17585)
* **Evidence**:
  * `0` SSL Decryption rules are configured across the rulebase.
* **Impact**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.
* **Remediation**:
  * Configure a dedicated, untrusted self-signed CA for `<forward-untrust-certificate>` and never install it in client trust stores.
  * Deploy phased SSL Forward Proxy & SSL Inbound Inspection decryption rules with minimum TLS 1.2.

#### [H2] Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services
* **Location**: Security Rules (line 4720), NAT Rules (line 1075)
* **Evidence**:
  * **7 of 32** active allow rules have **no Security Profiles**: #2 `CHILER_DATA_REPORT`, #9 `PANORAMA-TEST`, #15 `Panorama -vpn`, #42 `SD-WAN-BGP-1-1`, #43 `Trust-To-Internet-1-1`, #44 `Trust-To-Branch-1-1`, #45 `Hub-To-Hub-1-1`
* **Impact**: Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.
* **Remediation**:
  * Attach strict Security Profile Groups (AV, IPS, Anti-Spyware with DNS Sinkhole, File Blocking, WildFire) to all allow rules—especially inbound DNAT and VPN/inter-zone rules.
  * Restrict DNAT NAT rules from `service: any` to explicit required ports and enable log forwarding.

#### [H3] NGFW Operating in Port-Based Mode (23/32 Allow Rules Use `application: any`)
* **Location**: Security Rules (line 4720)
* **Evidence**:
  * **23 of 32 (71.9%)** active allow rules specify `application: any`.
  * **17 of 32 (53.1%)** active allow rules specify `service: any`.
* **Impact**: Relying on `application: any` and `service: any` bypasses PAN-OS App-ID enforcement, allowing tunneled applications, unauthorized remote tools, and arbitrary protocols over allowed ports.
* **Remediation**:
  * Use PAN-OS Policy Optimizer to transition `application: any` rules to explicit App-IDs.
  * Replace `service: any` with `application-default` or explicit service objects.

#### [H4] Telemetry Blind Spots, Missing Default-Rule Logging & Unencrypted/Undefined Log Profiles
* **Location**: Log Settings (line 4662)
* **Evidence**:
  * **10 of 46** security rules have `log-setting: None`.
  * Default rules (`interzone-default` / `intrazone-default`) are **not overridden**, leaving implicit drops unlogged.
  * 3 rule(s) disable `<log-end>no</log-end>`: ['BIPL_FULL_ACCESS_IT', 'GUEST_TO_WAN', 'Cleanup_Rule'].
* **Impact**: Unlogged rules, silent default drops, undefined log-forwarding profiles, and UDP syslog transport create forensic blind spots and risk dropping or exposing security telemetry.
* **Remediation**:
  * Attach a verified log-forwarding profile (e.g., `Rakholi-log forward` or TLS syslog) to all security rules with `log-end: yes`.
  * Override `interzone-default` and `intrazone-default` to enable session-end logging and log forwarding.
  * Forward all log types (`traffic`, `threat`, `url`, `auth`, `wildfire`, `tunnel`, `decryption`) over TCP or SSL/TLS (port 6514).

#### [H5] Missing Zone Protection Profiles & Incomplete DoS Protection Coverage
* **Location**: Zones (line 571), DoS Rules (line 7436)
* **Evidence**:
  * **4 active zone(s)** have no Zone Protection Profile: `VPN, DMZ, zone-to-hub, zone-internal`.
  * `0` DoS Protection rules are configured in the rulebase.
  * Zone Protection profile `WAN_Protection` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
  * Zone Protection profile `LAN_Protection` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
  * Zone Protection profile `SSLVPN_Protection` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
* **Impact**: Zones without Zone Protection or DoS rules lack defense against SYN/UDP/ICMP floods, host sweeps, port scans, and session-exhaustion attacks.
* **Remediation**:
  * Apply hardened Zone Protection Profiles (with SYN Cookies, flood limits, scan blocking, and spoofed/malformed packet drops) to all active zones.
  * Ensure DoS Protection rules cover `WAN -> LAN`, `WAN -> WAN` (VPN/Portal endpoints), and VPN zones with `action: protect`.

#### [H6] Deprecated IPSec/IKE Cryptography (`DH Group 2` / `3DES` / `SHA-1`) & Missing Tunnel Monitoring
* **Location**: IKE / IPSec (line 778)
* **Evidence**:
  * IPSec tunnel `Google-Cloud` (disabled) uses IPSec profile `Google_Cloud_IPSEC-Cry` ({'enc': ['aes-128-cbc'], 'auth': ['sha1'], 'dh': 'group2'}).
  * IKE Gateway `IKE-Gateway_GCS` (ikev2_prof) uses `Google_Cloud_IKE-Cry` ({'enc': ['aes-128-cbc'], 'hash': ['sha256'], 'dh': ['group2']}).
  * IPSec tunnel `Google-Cloud-Backup` (disabled) uses IPSec profile `Google_Cloud_IPSEC-Cry` ({'enc': ['aes-128-cbc'], 'auth': ['sha1'], 'dh': 'group2'}).
  * IKE Gateway `IKE-Gateway_GCS_Backup` (ikev2_prof) uses `Google_Cloud_IKE-Cry` ({'enc': ['aes-128-cbc'], 'hash': ['sha256'], 'dh': ['group2']}).
  * IPSec tunnel `Rakholi_to_Naroli` (disabled) uses IPSec profile `Panorama_tunnel` ({'enc': ['aes-256-cbc'], 'auth': ['sha256'], 'dh': 'group2'}).
  * IKE Gateway `Rakholi_to_Naroli` (ikev1_prof) uses `Panorama_tunnel` ({'enc': ['aes-256-cbc'], 'hash': ['sha256'], 'dh': ['group2']}).
  * IKE Gateway `Rakholi_to_Naroli` (ikev2_prof) uses `default` ({'enc': ['aes-128-cbc', '3des'], 'hash': ['sha1'], 'dh': ['group2']}).
  * IPSec tunnel `Rakholi_to_HO` (active) uses IPSec profile `HO` ({'enc': ['aes-128-cbc'], 'auth': ['sha256'], 'dh': 'group2'}).
  * Active IPSec tunnel(s) have `tunnel-monitor` disabled: `Rakholi_to_HO, Mumbai_1, Surat_1`.
* **Impact**: 1024-bit DH Group 2, 3DES, and SHA-1 are cryptographically weak against modern nation-state and GPU-accelerated attacks; disabled tunnel monitoring delays failover on dead VPN paths.
* **Remediation**:
  * Upgrade active IKE/IPSec crypto profiles to DH Group 14/19/20, AES-256-GCM/CBC, and SHA-256/384.
  * Enable IKEv2 DPD and IPSec Tunnel Monitor on all active site-to-site tunnels.

#### [H7] High Availability (HA) Resilience & Addressing Weaknesses
* **Location**: High Availability (line 202)
* **Evidence**:
  * HA `preemptive` is enabled (`yes`), risking repeated failover flapping.
  * No `ha1-backup` or `ha2-backup` interfaces configured.
  * HA1 control link encryption is not enabled.
  * HA `heartbeat-backup` is disabled.
* **Impact**: Missing HA leaves the perimeter as a single point of failure; when enabled without backup links, encryption, or non-preemptive election, a single cable/unit fault can cause flapping or split-brain.
* **Remediation**:
  * Disable `preemptive` failover unless specifically required, enable HA1 encryption and `heartbeat-backup`, and configure `ha1-backup` (e.g., over MGT).
  * Use dedicated RFC 1918/6598 private subnets on HA1/HA2 links rather than public IP ranges (`1.1.1.1`/`2.2.2.1`).

### Medium Findings (4)

#### [M1] Time Synchronization (NTP) & Threat/AV Signature Update Cadence Gaps
* **Location**: System / Update Schedule (line 51)
* **Evidence**:
  * NTP uses unauthenticated public pools (`0.asia.pool.ntp.org` / `1.asia.pool.ntp.org`).
  * Threat updates set to `['daily']` (best practice: every 30–60 mins).
  * Antivirus updates set to `['daily']` (best practice: hourly).
* **Impact**: Missing NTP causes clock drift that breaks TLS/IPSec validation and corrupts SIEM log timelines. Weekly or daily threat/AV schedules delay protection against newly released zero-day and CVE signatures.
* **Remediation**:
  * Configure redundant (preferably internal/authenticated) NTP servers.
  * Set Threat/Apps updates to **every 30 minutes**, Antivirus to **hourly**, and WildFire to **every 1–15 minutes**.

#### [M2] Security Profile Gaps (Missing WildFire, Disabled Credential Protection, Risky URL Lists)
* **Location**: Profiles / Profile Groups (line 8)
* **Evidence**:
  * **14 URL Filtering profile(s)** have `credential-enforcement` disabled.
* **Impact**: Disabled URL credential-enforcement fails to block corporate password submission on phishing sites; missing WildFire skips zero-day malware analysis; risky whitelists expose general users to offensive/piracy domains.
* **Remediation**:
  * Enable URL `credential-enforcement` (`ip-user` or `domain-credential-filter`) across all user URL profiles.
  * Include WildFire Analysis in all Security Profile Groups and remove offensive/activation domains from general corporate allowlists.

#### [M3] Management Plane Hardening, Password Policy & Public DNS Weaknesses
* **Location**: System / MGT Config (line 17006)
* **Evidence**:
  * MGT interface has no `<permitted-ip>` restriction.
  * Internal management profiles allow admin access from any IP: ethernet1/1 (zone `LAN`, profile `LAN_MGMT`, services=['https', 'ssh']).
  * Management web UI does not bind a hardened custom `<ssl-tls-service-profile>`.
  * System DNS uses public resolver(s) (`8.8.8.8` / `4.2.2.2`).
* **Impact**: Unrestricted internal management interfaces, weak password rotation/complexity, or reliance on public DNS resolvers widen the administrative attack surface and risk leaking internal DNS queries.
* **Remediation**:
  * Configure explicit `<permitted-ip>` allowlists on both the MGT interface and internal interface management profiles.
  * Enforce >=12-character password complexity across all 4 character classes with 60–90 day rotation and admin lockout.
  * Bind an explicit TLS 1.2/1.3 `ssl-tls-service-profile` to management and use internal enterprise DNS resolvers.

#### [M4] IP Addressing, Host-Bit CIDRs, BGP Authentication & DHCP Anomalies
* **Location**: Interfaces / Virtual Router / DHCP (line 1899)
* **Evidence**:
  * Internal/non-WAN interface `tunnel.900` (zone `zone-to-hub`) uses **public IP space** `30.30.30.124/32`.
  * Internal/non-WAN interface `tunnel.903` (zone `zone-to-hub`) uses **public IP space** `30.30.30.249/32`.
  * Internal/non-WAN interface `tunnel.906` (zone `zone-to-hub`) uses **public IP space** `30.30.30.33/32`.
  * Internal/non-WAN interface `tunnel.901` (zone `zone-to-hub`) uses **public IP space** `30.30.30.75/32`.
  * Internal/non-WAN interface `tunnel.904` (zone `zone-to-hub`) uses **public IP space** `30.30.30.174/32`.
  * Internal/non-WAN interface `tunnel.907` (zone `zone-to-hub`) uses **public IP space** `30.30.30.199/32`.
  * Internal/non-WAN interface `tunnel.902` (zone `zone-to-hub`) uses **public IP space** `30.30.30.211/32`.
  * Internal/non-WAN interface `tunnel.905` (zone `zone-to-hub`) uses **public IP space** `30.30.30.57/32`.
  * Internal/non-WAN interface `tunnel.908` (zone `zone-to-hub`) uses **public IP space** `30.30.30.9/32`.
  * Internal/non-WAN interface `loopback.901` (zone `zone-internal`) uses **public IP space** `13.13.13.1/32`.
* **Impact**: Using public IP ranges internally causes routing conflicts with real Internet prefixes; unauthenticated BGP sessions risk route injection; unlimited or empty DHCP scopes degrade IPAM hygiene.
* **Remediation**:
  * Migrate any non-WAN public IP ranges (e.g., `172.168.1.0/24`) to valid RFC 1918 subnets and fix typo IPs / host-bit CIDRs.
  * Configure BGP MD5/TCP-AO peer authentication and bounded DHCP lease timeouts.

### Low Findings (2)

#### [L1] Configuration Bloat (19.9% Unused Addresses, Empty Zones & Stale Objects)
* **Location**: Addresses / Services / Zones (line 571)
* **Evidence**:
  * Unused Address Objects: **202 of 1015 (19.9%)**.
  * Unused Address Groups: **10 of 19 (52.6%)**.
  * Unused Custom Services: **28 of 59 (47.5%)**.
  * Empty/unused security zones (6): `trust, untrust, Tap_Zone, zone-to-branch, zone-internet, zone-to-pa-hub`.
  * Empty local VPN user-groups (16): `Open_Group, Clientless_Open_Group_C, Guest_Group, Director_Access, Executive_Access, Executive_with_ltd_Access, Staff_ltd_Access, Staff_ltd_Access_with_Exce, Social_network_block, Director_full_access, PWC_ACCESS, aws_access, Bipl_UNRST_Group, BIPLDEV_EXT_VENDOR, BIPL_DIRECTOR_ACCESS, RFID_SIGNODE`.
* **Impact**: Large numbers of orphaned objects, empty zones, and disabled rules increase policy review complexity and risk accidental object reuse.
* **Remediation**:
  * Prune unused address objects, address groups, services, unused certificates, and empty zones/user-groups.
  * Remove permanently disabled rules after confirming retirement.

#### [L2] Missing Policy Documentation (28 of 46 Rules Lack Descriptions)
* **Location**: Security Rules (line 4720)
* **Evidence**:
  * **28 of 46** security rules have empty `<description>` fields.
* **Impact**: Undocumented firewall rules make audit traceability, ownership verification, and rule lifecycle retirement difficult.
* **Remediation**:
  * Populate `<description>` on all rules with business owner, purpose, and change ticket reference.

---

## 4. Complete Security Rulebase Analysis Matrix

| # | Rule Name | From -> To | Action | App / Service | Profiles | Log Profile | Audit Verdict |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `CP_PLC` | `LAN -> WAN` | allow | `any / BIPL_HTTPS,BIPL_TCP_CHILAR_5000,TCP_5700` | `virus:BHILOSA_AV` | `None` | Medium: Unlogged |
| 2 | `CHILER_DATA_REPORT` | `LAN -> WAN` | allow | `any / BIPL_TCP_CHILAR_5000` | `None` | `None` | High: No Profiles & Unlogged |
| 3 | `Countery_block` | `any -> any` | deny | `any / any` | `None` | `Rakholi-log forward` | Explicit Deny |
| 4 | `Countery_blockingk-inbound` | `any -> any` | deny | `any / any` | `None` | `Rakholi-log forward` | Explicit Deny |
| 5 | `DNS_Sinkhole` | `any -> any` | deny | `any / any` | `None` | `Rakholi-log forward` | Explicit Deny |
| 6 | `QUIC-APP-BLOCK` | `LAN -> WAN` | deny | `quic / UDP-443 and 80` | `None` | `Rakholi-log forward` | Bypassed (Svc=UDP-443 and 80) |
| 7 | `EDL_Block_LIST_Inbound` | `any -> any` | deny | `any / any` | `None` | `Rakholi-log forward` | Broken (Dst instead of Src) |
| 8 | `EDL_Block_LIST_Outbound` | `any -> any` | deny | `any / any` | `None` | `Rakholi-log forward` | Explicit Deny |
| 9 | `PANORAMA-TEST` | `LAN -> WAN` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 10 | `ssl_vpn_vpn` | `SSLVPN -> VPN` | allow | `any / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Medium: Any App/Svc |
| 11 | `LAN_TO_LAN_Block` | `LAN -> LAN` | deny | `any / application-default` | `None` | `Rakholi-log forward` | Explicit Deny |
| 12 | `LAN_to_LAN_Block1` | `LAN -> LAN` | deny | `any / application-default` | `None` | `Rakholi-log forward` | Explicit Deny |
| 13 | `Vpn_test` | `VPN -> LAN,VPN` | allow | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 14 | `Vpn_test-1` | `LAN,VPN -> LAN,VPN` | allow | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 15 | `Panorama -vpn` | `LAN,VPN -> LAN,VPN` | allow | `any / 3978_TCP,3978_UDP` | `None` | `Rakholi-log forward` | High: No Security Profiles |
| 16 | `Palo Alto Updates` | `LAN -> WAN` | allow | `dns,dns-over-https,paloalto-shared-services... / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 17 | `management_ip` | `LAN -> WAN` | allow | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 18 | `Lan-Vpn_GoogleCloud` | `LAN -> VPN` | allow | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Shadowed by #14 |
| 19 | `Vpn_Lan_GoogleCloud` | `VPN -> LAN` | allow | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Shadowed by #14 |
| 20 | `WAN TO WAN_GP` | `WAN -> WAN` | allow | `bgp,panos-global-protect,panos-web-interface / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 21 | `Anydesk_Allow` | `LAN -> WAN` | allow | `anydesk,teamviewer / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 22 | `Anydesk_Allow-1` | `LAN -> WAN` | allow | `ssl / tcp_6568` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 23 | `BIPL_O365-REDIFF_BLOCK` | `LAN -> WAN` | drop | `any / any` | `virus:BHILOSA_AV` | `None` | Medium: Unlogged |
| 24 | `BIPL_O365` | `LAN -> WAN` | allow | `ms-office365,ms-update,outlook-web... / BIPL_HTTPS,BIPL_IMAP,BIPL_SMTP` | `virus:BHILOSA_AV` | `None` | Medium: Unlogged |
| 25 | `POSTMASTER_FOR_ALL` | `LAN -> WAN` | allow | `any / BIPL_POSTMASTER_GMAIL,service-https,UDP-4501` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 26 | `Cortex-XDR` | `LAN -> WAN` | allow | `cortex-xdr,paloalto-traps,traps-management-service / application-default` | `BHILOSA_DEFAULT` | `None` | Medium: Unlogged |
| 27 | `Gmail_Outlook_Access` | `LAN -> WAN` | allow | `gmail,gmail-base,google-base / BIPL_POSTMASTER_GMAIL` | `BHILOSA_DEFAULT-Management` | `Rakholi-log forward` | Pass / Monitored |
| 28 | `BIPL_FULL_ACCESS_IT` | `LAN -> WAN` | allow | `any / any` | `Alert` | `Rakholi-log forward` | Medium: Any App/Svc |
| 29 | `Anydesk_Block` | `LAN -> WAN` | deny | `anydesk,BIPL_BLOCK_FOR_ALL,BIPL_CLOUD_STORAGE_BLOCK... / any` | `None` | `Rakholi-log forward` | Explicit Deny |
| 30 | `BIPL_FULL_ACCESS_HM` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT-Management` | `Rakholi-log forward` | Medium: Any App/Svc |
| 31 | `Anydesk_Block-1` | `LAN -> WAN` | deny | `BIPL_COM_USER_BLOCK,ssl / tcp_6568` | `None` | `Rakholi-log forward` | Bypassed (Svc=tcp_6568) |
| 32 | `BIPL_FULL_ACCESS` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT-Management` | `Rakholi-log forward` | Medium: Any App/Svc |
| 33 | `HR_Internet_Access-1` | `LAN -> WAN` | deny | `BIPL_BLOCK_FOR_ALL,yahoo-mail / any` | `BHILOSA_DEFAULT-HR` | `Rakholi-log forward` | Explicit Deny |
| 34 | `HR_Internet_Access` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT-HR` | `Rakholi-log forward` | Medium: Any App/Svc |
| 35 | `Excise_Internet_Access` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT-Excies` | `Rakholi-log forward` | Medium: Any App/Svc |
| 36 | `GUEST_TO_WAN` | `LAN -> WAN` | allow | `any / any` | `virus:BHILOSA_AV, spyware:BHILOSA_AS, vulnerability:BHILOSA_VP, wildfire-analysis:BHILOSA_WF` | `Rakholi-log forward` | Medium: Any App/Svc |
| 37 | `Management_Internet_Internet_Access` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT-Management` | `Rakholi-log forward` | Medium: Any App/Svc |
| 38 | `LAN to LAN` | `LAN,SSLVPN -> LAN` | allow | `any / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Medium: Any App/Svc |
| 39 | `LAN_ to WAN` | `LAN -> WAN` | deny | `any / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Explicit Deny |
| 40 | `SSL_VPN to WAN` | `SSLVPN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Medium: Any App/Svc |
| 41 | `WAN TO WAN` | `WAN -> WAN` | allow | `ike,ipsec,paloalto-dns-security... / any` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Pass / Monitored |
| 42 | `SD-WAN-BGP-1-1` | `zone-internal,zone-to-branch -> WAN,zone-internal,zone-to-branch,zone-to-hub` | allow | `bgp,icmp / any` | `None` | `None` | High: No Profiles & Unlogged |
| 43 | `Trust-To-Internet-1-1` | `LAN,zone-internal -> zone-internet` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 44 | `Trust-To-Branch-1-1` | `LAN,zone-to-branch -> LAN,zone-to-branch,zone-to-hub` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 45 | `Hub-To-Hub-1-1` | `SSLVPN,zone-to-hub -> LAN,zone-to-branch,zone-to-hub` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 46 | `Cleanup_Rule` | `any -> any` | deny | `any / application-default` | `BHILOSA_DEFAULT` | `Rakholi-log forward` | Explicit Deny |