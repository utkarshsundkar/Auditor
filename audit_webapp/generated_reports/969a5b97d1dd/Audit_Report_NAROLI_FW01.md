# Palo Alto Networks (`NAROLI_FW01`) Security & Configuration Audit Report

**Target Configuration**: `.merged-running-config.xml` (37,444 lines)  
**Device Hostname**: `NAROLI_FW01` (Template: `NAROLI_FW01`)  
**PAN-OS Version**: `11.1.0`  
**Audit Date**: December 21, 2026  
**Scope**: 98 Security Rules, 67 NAT Rules, 4 PBF, 2 SD-WAN, 2 DoS, 15 Zones, 48 Interfaces, 1467 Address Objects

---

## 1. Executive Summary

Findings breakdown: **4 Critical**, **5 High**, **4 Medium**, **2 Low/Hygiene**.

> [!CAUTION]
> **Top Urgent Risks**:
> 1. **[C1] Policy Shadowing & Broken Blocklist / EDL Enforcement**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
> 2. **[C2] Single-Factor GlobalProtect VPN Without Account Lockout**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
> 3. **[C3] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.
> 4. **[C4] Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services**: Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.

---

## 2. Device Profile & System Posture

| Parameter | Detected Value |
| :--- | :--- |
| **Hostname / Template** | `NAROLI_FW01` / `NAROLI_FW01` |
| **Panorama Server** | `10.10.0.11` |
| **Management IP / GW** | `10.10.0.218` / `10.10.0.1` (Permitted IPs: `Unrestricted`) |
| **High Availability** | `Enabled (Active/Passive, Preemptive=True)` |
| **NTP / Timezone** | `0.asia.pool.ntp.org` / `Asia/Kolkata` |
| **DNS Resolvers** | `8.8.8.8` / `4.2.2.2` |
| **Update Schedules** | Threats: `['daily']` | AV: `['daily']` | WildFire: `['every-15-mins']` |
| **Password Complexity** | `enabled=yes, min=12, expiry=60` |
| **Admin Lockout / Idle** | `5 attempts / 30m` / `10 min` |
| **SSL Decryption Rules** | `2` (Trust CA: `decryption`, Untrust CA: `decryption`) |

---

## 3. Detailed Security Findings

### Critical Findings (4)

#### [C1] Policy Shadowing & Broken Blocklist / EDL Enforcement
* **Location**: Security Rulebase (line 5794)
* **Evidence**:
  * Detected **4 rule-shadowing overlap(s)**: Rule #9 (`IT_Work_1-1`) shadows #39 (`Yaho-mail`, action=allow); Rule #72 (`PAnorama_VPN`) shadows #73 (`LAN_DNS`, action=allow); Rule #72 (`PAnorama_VPN`) shadows #74 (`LAN_VPN-1`, action=allow); Rule #72 (`PAnorama_VPN`) shadows #75 (`VPN_LAN`, action=allow)
  * Rule #41 (`Anydesk-Block`) only denies service `['Anydesk_6568']`, allowing blocklisted IPs on all other ports.
* **Impact**: Shadowed deny/EDL/geo-block rules and misconfigured blocklist rules are never enforced, silently allowing traffic from/to malicious IPs, blocked applications, or unapproved destinations.
* **Remediation**:
  * Place all Threat Intelligence EDL, Country-Block, and DNS Sinkhole deny rules at the top of the rulebase (Positions #1–#6) with `<source>` and `<destination>` properly oriented.
  * Ensure blocklist rules match `service: any` and `application: any` across all relevant zones.
  * Narrow or remove overly broad `any -> any` allow rules (or move them below specific deny/allow rules).
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  move vsys vsys1 rulebase security rules Yaho-mail position before IT_Work_1-1
  move vsys vsys1 rulebase security rules LAN_DNS position before PAnorama_VPN
  move vsys vsys1 rulebase security rules LAN_VPN-1 position before PAnorama_VPN
  move vsys vsys1 rulebase security rules VPN_LAN position before PAnorama_VPN
  set vsys vsys1 rulebase security rules Anydesk-Block service any
  set vsys vsys1 rulebase security rules Anydesk-Block application any
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath *//rulebase/security/rules
  test security-policy-match from <src-zone> to <dst-zone> source <src-ip> destination <dst-ip> protocol tcp destination-port <port>
  show session all filter destination <dst-ip>
  ```

#### [C2] Single-Factor GlobalProtect VPN Without Account Lockout
* **Location**: Auth Profiles (line 4115)
* **Evidence**:
  * Auth Profile `Local` uses `local-database` (47 local users) with `mfa-enable: no` and `lockout: NONE`.
  * GlobalProtect Portal enables `save-user-credentials: 1`.
* **Impact**: Expired certificates break or degrade TLS trust (training users to ignore warnings), while single-factor local VPN auth without account lockout exposes internal networks to unlimited password-spraying and credential brute-force attacks.
* **Remediation**:
  * Enforce Multi-Factor Authentication (SAML/RADIUS/Duo/Okta) on all remote access VPN authentication profiles.
  * Configure account lockout (`failed-attempts: 5`, `lockout-time: 15`) and disable `save-user-credentials`.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set shared authentication-profile Local multi-factor-auth mfa-enable yes
  set shared authentication-profile Local lockout failed-attempts 5
  set shared authentication-profile Local lockout lockout-time 15
  set vsys vsys1 global-protect global-protect-portal GP_RK client-config configs <config-name> save-user-credentials no
  set vsys vsys1 global-protect global-protect-portal GP_TATA client-config configs <config-name> save-user-credentials no
  set vsys vsys1 global-protect global-protect-portal GP_Airtel client-config configs <config-name> save-user-credentials no
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath shared/certificate
  show config running xpath shared/ssl-tls-service-profile
  show config running xpath shared/authentication-profile
  show config running xpath *//global-protect
  ```

#### [C3] SSL/TLS Decryption Trust-Bypass Configuration & Absent Decryption Policy
* **Location**: SSL Decrypt (line 30528)
* **Evidence**:
  * Both `forward-trust-certificate` and `forward-untrust-certificate` use the **same CA (`decryption`)** (line 30528).
* **Impact**: Using the same trusted CA for `forward-untrust-certificate` causes clients to silently accept expired, self-signed, or spoofed upstream certificates when decrypted. With 0 decryption rules active, AV/IPS/WildFire/File-Blocking cannot inspect encrypted TLS payloads.
* **Remediation**:
  * Configure a dedicated, untrusted self-signed CA for `<forward-untrust-certificate>` and never install it in client trust stores.
  * Deploy phased SSL Forward Proxy & SSL Inbound Inspection decryption rules with minimum TLS 1.2.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set shared ssl-decrypt forward-untrust-certificate rsa <dedicated-untrusted-ca>
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath shared/ssl-decrypt
  show config running xpath *//rulebase/decryption
  show config running xpath *//profiles/decryption
  ```

#### [C4] Uninspected Allow Rules & Unprotected / Unlogged Inbound DNAT Services
* **Location**: Security Rules (line 5794), NAT Rules (line 1398)
* **Evidence**:
  * Rule #2 (`Allow_Partner_Portal_Inbound`) permitting inbound WAN traffic has profiles=True, log_setting=None
  * Rule #18 (`HO-NAROLI-Backup-Policy`) permitting inbound WAN traffic has profiles=True, log_setting=None
  * Rule #28 (`POY_PHONEX_AUTO_0.32`) permitting inbound WAN traffic has profiles=False, log_setting=IoT Security Default Profile
  * Rule #54 (`Devlopment APP API access for Leap India`) permitting inbound WAN traffic has profiles=False, log_setting=None
  * Rule #55 (`Devlopment APP API access for Leap India-2.71`) permitting inbound WAN traffic has profiles=False, log_setting=None
  * Rule #91 (`panorama-test`) permitting inbound WAN traffic has profiles=True, log_setting=None
  * **16 of 80** active allow rules have **no Security Profiles**: #1 `Test`, #3 `Test_Email`, #4 `CHILLER_CP_6`, #6 `SD-WAN-IP ALLOW`, #11 `MAGMT-IP`, #15 `ip-messanger`, #16 `SD-WAN-TUNNLE`, #28 `POY_PHONEX_AUTO_0.32`, #43 `Management_Internet`, #44 `SAP_EXCISE_LEAGLE`, #54 `Devlopment APP API access for Leap India`, #55 `Devlopment APP API access for Leap India-2.71` ...
* **Impact**: Traffic matching unprofiled allow rules bypasses Antivirus, Vulnerability Protection (IPS), Anti-Spyware, File Blocking, and WildFire. Unlogged inbound DNAT rules leave perimeter exploits invisible to the SIEM.
* **Remediation**:
  * Attach strict Security Profile Groups (AV, IPS, Anti-Spyware with DNS Sinkhole, File Blocking, WildFire) to all allow rules—especially inbound DNAT and VPN/inter-zone rules.
  * Restrict DNAT NAT rules from `service: any` to explicit required ports and enable log forwarding.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set vsys vsys1 rulebase security rules Test profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules Test_Email profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules CHILLER_CP_6 profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules MAGMT-IP profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules ip-messanger profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules SD-WAN-TUNNLE profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules POY_PHONEX_AUTO_0.32 profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules Management_Internet profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules SAP_EXCISE_LEAGLE profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound log-end yes
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy log-end yes
  set vsys vsys1 rulebase security rules POY_PHONEX_AUTO_0.32 profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India" log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India" log-end yes
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India" profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India-2.71" log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India-2.71" log-end yes
  set vsys vsys1 rulebase security rules "Devlopment APP API access for Leap India-2.71" profile-setting group BHILOSA_DEFAULT
  set vsys vsys1 rulebase security rules panorama-test log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules panorama-test log-end yes
  set vsys vsys1 rulebase security rules PartnerPortal log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules PartnerPortal log-end yes
  set vsys vsys1 rulebase nat rules POY_PHONEX_AUTO_0.32 service <required-service-object>
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  test security-policy-match from <wan-zone> to <lan-zone> source <public-ip> destination <internal-ip> protocol tcp destination-port <port>
  test nat-policy-match source <public-ip> destination <internal-ip> protocol tcp destination-port <port>
  show session all filter destination <internal-ip>
  show config running xpath *//rulebase/security/rules
  ```

### High Findings (5)

#### [H1] NGFW Operating in Port-Based Mode (64/80 Allow Rules Use `application: any`)
* **Location**: Security Rules (line 5794)
* **Evidence**:
  * **64 of 80 (80.0%)** active allow rules specify `application: any`.
  * **42 of 80 (52.5%)** active allow rules specify `service: any`.
* **Impact**: Relying on `application: any` and `service: any` bypasses PAN-OS App-ID enforcement, allowing tunneled applications, unauthorized remote tools, and arbitrary protocols over allowed ports.
* **Remediation**:
  * Use PAN-OS Policy Optimizer to transition `application: any` rules to explicit App-IDs.
  * Replace `service: any` with `application-default` or explicit service objects.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set vsys vsys1 rulebase security rules Test application <app-id>
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound application <app-id>
  set vsys vsys1 rulebase security rules Test_Email application <app-id>
  set vsys vsys1 rulebase security rules CHILLER_CP_6 application <app-id>
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" application <app-id>
  set vsys vsys1 rulebase security rules IT_Work_1-1 application <app-id>
  set vsys vsys1 rulebase security rules MAGMT-IP application <app-id>
  set vsys vsys1 rulebase security rules AWS_192.168.1.37 application <app-id>
  set vsys vsys1 rulebase security rules ip-messanger application <app-id>
  set vsys vsys1 rulebase security rules SD-WAN-TUNNLE application <app-id>
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" service application-default
  set vsys vsys1 rulebase security rules IT_Work_1-1 service application-default
  set vsys vsys1 rulebase security rules MAGMT-IP service application-default
  set vsys vsys1 rulebase security rules AWS_192.168.1.37 service application-default
  set vsys vsys1 rulebase security rules SAP_to_Proxy-2.71 service application-default
  set vsys vsys1 rulebase security rules BIPL_O365_NEW service application-default
  set vsys vsys1 rulebase security rules Gmail_FQDN service application-default
  set vsys vsys1 rulebase security rules IT_Work_1 service application-default
  set vsys vsys1 rulebase security rules Management_Internet service application-default
  set vsys vsys1 rulebase security rules SAP_EXCISE_LEAGLE service application-default
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath *//rulebase/security/rules
  test security-policy-match from <src-zone> to <dst-zone> source <src-ip> destination <dst-ip> protocol tcp destination-port <port> application <app-name>
  show session all filter application <app-name>
  ```

#### [H2] Telemetry Blind Spots, Missing Default-Rule Logging & Unencrypted/Undefined Log Profiles
* **Location**: Log Settings (line 5736)
* **Evidence**:
  * **34 of 98** security rules have `log-setting: None`.
  * **64 rules** reference log profile `IoT Security Default Profile`, which is **not defined** in local/merged `<log-settings>` (defined profiles: `['Rakholi-log forward']`).
  * 2 rule(s) disable `<log-end>no</log-end>`: ['IT_Work_1', 'SAP_EXCISE_LEAGLE'].
* **Impact**: Unlogged rules, silent default drops, undefined log-forwarding profiles, and UDP syslog transport create forensic blind spots and risk dropping or exposing security telemetry.
* **Remediation**:
  * Attach a verified log-forwarding profile (e.g., `Rakholi-log forward` or TLS syslog) to all security rules with `log-end: yes`.
  * Override `interzone-default` and `intrazone-default` to enable session-end logging and log forwarding.
  * Forward all log types (`traffic`, `threat`, `url`, `auth`, `wildfire`, `tunnel`, `decryption`) over TCP or SSL/TLS (port 6514).
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set vsys vsys1 rulebase security rules Test log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Test log-end yes
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound log-end yes
  set vsys vsys1 rulebase security rules Test_Email log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Test_Email log-end yes
  set vsys vsys1 rulebase security rules CHILLER_CP_6 log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules CHILLER_CP_6 log-end yes
  set vsys vsys1 rulebase security rules "UNUSUAL TRAFFIC BLOCK 173.18.24" log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules "UNUSUAL TRAFFIC BLOCK 173.18.24" log-end yes
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" log-end yes
  set vsys vsys1 rulebase security rules IT_Work_1-1 log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules IT_Work_1-1 log-end yes
  set vsys vsys1 rulebase security rules XDR_EDL_URL_BLOCK log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules XDR_EDL_URL_BLOCK log-end yes
  set vsys vsys1 rulebase security rules Cortex-XDR log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Cortex-XDR log-end yes
  set vsys vsys1 rulebase security rules AWS_192.168.1.37 log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules AWS_192.168.1.37 log-end yes
  set vsys vsys1 rulebase security rules ip-messanger log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules ip-messanger log-end yes
  set vsys vsys1 rulebase security rules SD-WAN-TUNNLE log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules SD-WAN-TUNNLE log-end yes
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy-1 log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy-1 log-end yes
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy log-end yes
  set vsys vsys1 rulebase security rules Storage-block log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules Storage-block log-end yes
  set vsys vsys1 rulebase security rules COUNTRY-BLOKING_INBOUND log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules COUNTRY-BLOKING_OUTBOUND- log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules DNS-sinkhole log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules MAGMT-IP log-setting "Rakholi-log forward"
  set vsys vsys1 rulebase security rules WP_YT_BLOCK_APP log-setting "Rakholi-log forward"
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show log type traffic
  show log type threat
  show log type auth
  show config running xpath *//log-settings
  ```

#### [H3] Missing Zone Protection Profiles & Incomplete DoS Protection Coverage
* **Location**: Zones (line 750), DoS Rules (line 11967)
* **Evidence**:
  * **3 active zone(s)** have no Zone Protection Profile: `AZURE_VPN, zone-to-branch, zone-internal`.
  * Zone Protection profile `LAN` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
  * Zone Protection profile `WAN` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
  * Zone Protection profile `VPN` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
  * Zone Protection profile `SSL_VPN` uses `RED` instead of `SYN Cookies` for TCP-SYN flood mitigation.
* **Impact**: Zones without Zone Protection or DoS rules lack defense against SYN/UDP/ICMP floods, host sweeps, port scans, and session-exhaustion attacks.
* **Remediation**:
  * Apply hardened Zone Protection Profiles (with SYN Cookies, flood limits, scan blocking, and spoofed/malformed packet drops) to all active zones.
  * Ensure DoS Protection rules cover `WAN -> LAN`, `WAN -> WAN` (VPN/Portal endpoints), and VPN zones with `action: protect`.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set network profiles zone-protection-profile LAN flood tcp-syn syn-cookies yes
  delete network profiles zone-protection-profile LAN flood tcp-syn red
  set network profiles zone-protection-profile WAN flood tcp-syn syn-cookies yes
  delete network profiles zone-protection-profile WAN flood tcp-syn red
  set network profiles zone-protection-profile VPN flood tcp-syn syn-cookies yes
  delete network profiles zone-protection-profile VPN flood tcp-syn red
  set network profiles zone-protection-profile SSL_VPN flood tcp-syn syn-cookies yes
  delete network profiles zone-protection-profile SSL_VPN flood tcp-syn red
  set vsys vsys1 zone AZURE_VPN network zone-protection-profile LAN
  set vsys vsys1 zone zone-to-branch network zone-protection-profile LAN
  set vsys vsys1 zone zone-internal network zone-protection-profile LAN
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath network/profiles/zone-protection-profile
  show config running xpath *//zone/entry/network/zone-protection-profile
  show config running xpath *//rulebase/dos
  ```

#### [H4] Deprecated IPSec/IKE Cryptography (`DH Group 2` / `3DES` / `SHA-1`) & Missing Tunnel Monitoring
* **Location**: IKE / IPSec (line 1025)
* **Evidence**:
  * IPSec tunnel `rakholi` (disabled) uses IPSec profile `panorama` ({'enc': ['aes-256-cbc'], 'auth': ['sha256'], 'dh': 'group2'}).
  * IKE Gateway `Naroli_to_Rakholi` (ikev1_prof) uses `panorama-rakholi` ({'enc': ['aes-256-cbc'], 'hash': ['sha256'], 'dh': ['group2']}).
  * IKE Gateway `Naroli_to_Rakholi` (ikev2_prof) uses `default` ({'enc': ['aes-128-cbc', '3des'], 'hash': ['sha1'], 'dh': ['group2']}).
  * IPSec tunnel `IPSEC_NAROLI_AWS` (disabled) uses IPSec profile `IPSECCRY_NAROLI_AWS` ({'enc': ['aes-128-cbc'], 'auth': ['sha1'], 'dh': 'group2'}).
  * IKE Gateway `NAROLI_TO_AWS` (ikev1_prof) uses `IKECRY_NAROLI_AWS` ({'enc': ['aes-128-cbc'], 'hash': ['sha1'], 'dh': ['group2']}).
  * IPSec tunnel `IPSEC2_NARULI_AWS` (disabled) uses IPSec profile `IPSECCRY_NAROLI_AWS` ({'enc': ['aes-128-cbc'], 'auth': ['sha1'], 'dh': 'group2'}).
  * IKE Gateway `naroli2_to_aws` (ikev1_prof) uses `IKECRY_NAROLI_AWS` ({'enc': ['aes-128-cbc'], 'hash': ['sha1'], 'dh': ['group2']}).
  * IPSec tunnel `Azure_VPN` (active) uses IPSec profile `Azure_vpn` ({'enc': ['aes-256-gcm'], 'auth': ['sha1'], 'dh': 'group2'}).
  * Active IPSec tunnel(s) have `tunnel-monitor` disabled: `Azure_VPN, NAROLI-TO-AWS-2025, NAROLI-TO-AWS-2026-Airtel`.
* **Impact**: 1024-bit DH Group 2, 3DES, and SHA-1 are cryptographically weak against modern nation-state and GPU-accelerated attacks; disabled tunnel monitoring delays failover on dead VPN paths.
* **Remediation**:
  * Upgrade active IKE/IPSec crypto profiles to DH Group 14/19/20, AES-256-GCM/CBC, and SHA-256/384.
  * Enable IKEv2 DPD and IPSec Tunnel Monitor on all active site-to-site tunnels.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  delete network ipsec crypto-profiles ipsec-crypto-profiles Azure_vpn esp
  set network ipsec crypto-profiles ipsec-crypto-profiles Azure_vpn esp encryption aes-256-cbc authentication sha-256
  set network ipsec crypto-profiles ipsec-crypto-profiles Azure_vpn dh-group group14
  delete network ipsec crypto-profiles ipsec-crypto-profiles IPSECCRY_NAROLI_AWS esp
  set network ipsec crypto-profiles ipsec-crypto-profiles IPSECCRY_NAROLI_AWS esp encryption aes-256-cbc authentication sha-256
  set network ipsec crypto-profiles ipsec-crypto-profiles IPSECCRY_NAROLI_AWS dh-group group14
  delete network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2025 esp
  set network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2025 esp encryption aes-256-cbc authentication sha-256
  set network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2025 dh-group group14
  delete network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2026-Airtel esp
  set network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2026-Airtel esp encryption aes-256-cbc authentication sha-256
  set network ipsec crypto-profiles ipsec-crypto-profiles NAROLI-TO-AWS-2026-Airtel dh-group group14
  delete network ipsec crypto-profiles ipsec-crypto-profiles panorama esp
  set network ipsec crypto-profiles ipsec-crypto-profiles panorama esp encryption aes-256-cbc authentication sha-256
  set network ipsec crypto-profiles ipsec-crypto-profiles panorama dh-group group14
  delete network ike crypto-profiles ike-crypto-profiles Azure_Vpn encryption
  delete network ike crypto-profiles ike-crypto-profiles Azure_Vpn hash
  delete network ike crypto-profiles ike-crypto-profiles Azure_Vpn dh-group
  set network ike crypto-profiles ike-crypto-profiles Azure_Vpn encryption aes-256-cbc
  set network ike crypto-profiles ike-crypto-profiles Azure_Vpn hash sha-256
  set network ike crypto-profiles ike-crypto-profiles Azure_Vpn dh-group group14
  delete network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS encryption
  delete network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS hash
  delete network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS dh-group
  set network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS encryption aes-256-cbc
  set network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS hash sha-256
  set network ike crypto-profiles ike-crypto-profiles IKECRY_NAROLI_AWS dh-group group14
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 encryption
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 hash
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 dh-group
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 encryption aes-256-cbc
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 hash sha-256
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2025 dh-group group14
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel encryption
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel hash
  delete network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel dh-group
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel encryption aes-256-cbc
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel hash sha-256
  set network ike crypto-profiles ike-crypto-profiles NAROLI-TO-AWS-2026-Airtel dh-group group14
  delete network ike crypto-profiles ike-crypto-profiles panorama-rakholi encryption
  delete network ike crypto-profiles ike-crypto-profiles panorama-rakholi hash
  delete network ike crypto-profiles ike-crypto-profiles panorama-rakholi dh-group
  set network ike crypto-profiles ike-crypto-profiles panorama-rakholi encryption aes-256-cbc
  set network ike crypto-profiles ike-crypto-profiles panorama-rakholi hash sha-256
  set network ike crypto-profiles ike-crypto-profiles panorama-rakholi dh-group group14
  set network ike gateway gw_0102_021201115171_0102 protocol ikev2 dpd enable yes
  set network ike gateway gw_0102_021201115171_0103 protocol ikev2 dpd enable yes
  set network ike gateway gw_0104_021201115171_0102 protocol ikev2 dpd enable yes
  set network ike gateway gw_0104_021201115171_0103 protocol ikev2 dpd enable yes
  set network ike gateway gw_0105_021201115171_0102 protocol ikev2 dpd enable yes
  set network ike gateway gw_0105_021201115171_0103 protocol ikev2 dpd enable yes
  set network tunnel ipsec Azure_VPN tunnel-monitor enable yes
  set network tunnel ipsec NAROLI-TO-AWS-2025 tunnel-monitor enable yes
  set network tunnel ipsec NAROLI-TO-AWS-2026-Airtel tunnel-monitor enable yes
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show vpn ike-sa
  show vpn ipsec-sa
  show config running xpath network/ike
  show config running xpath network/tunnel
  ```

#### [H5] High Availability (HA) Resilience & Addressing Weaknesses
* **Location**: High Availability (line 193)
* **Evidence**:
  * HA `preemptive` is enabled (`yes`), risking repeated failover flapping.
  * No `ha1-backup` or `ha2-backup` interfaces configured.
  * HA1 control link encryption is not enabled.
  * HA `heartbeat-backup` is disabled.
* **Impact**: Missing HA leaves the perimeter as a single point of failure; when enabled without backup links, encryption, or non-preemptive election, a single cable/unit fault can cause flapping or split-brain.
* **Remediation**:
  * Disable `preemptive` failover unless specifically required, enable HA1 encryption and `heartbeat-backup`, and configure `ha1-backup` (e.g., over MGT).
  * Use dedicated RFC 1918/6598 private subnets on HA1/HA2 links rather than public IP ranges (`1.1.1.1`/`2.2.2.1`).
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set deviceconfig high-availability group election-option preemptive no
  set deviceconfig high-availability interface ha1-backup <backup-interface>
  set deviceconfig high-availability interface ha1 encryption enabled yes
  set deviceconfig high-availability group election-option heartbeat-backup yes
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show high-availability state
  show config running xpath deviceconfig/high-availability
  show interface all | match ha
  ```

### Medium Findings (4)

#### [M1] Time Synchronization (NTP) & Threat/AV Signature Update Cadence Gaps
* **Location**: System / Update Schedule (line 14)
* **Evidence**:
  * NTP uses unauthenticated public pools (`0.asia.pool.ntp.org` / `None`).
  * Threat updates set to `['daily']` (best practice: every 30–60 mins).
  * Antivirus updates set to `['daily']` (best practice: hourly).
* **Impact**: Missing NTP causes clock drift that breaks TLS/IPSec validation and corrupts SIEM log timelines. Weekly or daily threat/AV schedules delay protection against newly released zero-day and CVE signatures.
* **Remediation**:
  * Configure redundant (preferably internal/authenticated) NTP servers.
  * Set Threat/Apps updates to **every 30 minutes**, Antivirus to **hourly**, and WildFire to **every 1–15 minutes**.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set deviceconfig system ntp-servers primary-ntp-server authentication-type symmetric-key <ntp-key-id>
  set deviceconfig system update-schedule threats recurring every-30-min
  set deviceconfig system update-schedule anti-virus recurring hourly
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath deviceconfig/system/ntp-servers
  show config running xpath deviceconfig/system/update-schedule
  show jobs all
  ```

#### [M2] Security Profile Gaps (Missing WildFire, Disabled Credential Protection, Risky URL Lists)
* **Location**: Profiles / Profile Groups (line 76)
* **Evidence**:
  * Profile group(s) omit `wildfire-analysis`: `IT_Work`.
  * **32 URL Filtering profile(s)** have `credential-enforcement` disabled.
* **Impact**: Disabled URL credential-enforcement fails to block corporate password submission on phishing sites; missing WildFire skips zero-day malware analysis; risky whitelists expose general users to offensive/piracy domains.
* **Remediation**:
  * Enable URL `credential-enforcement` (`ip-user` or `domain-credential-filter`) across all user URL profiles.
  * Include WildFire Analysis in all Security Profile Groups and remove offensive/activation domains from general corporate allowlists.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set vsys vsys1 profile-group IT_Work wildfire-analysis <wildfire-analysis-profile>
  set vsys vsys1 profiles url-filtering BHILOSA_UF_Default credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering "BIPL_Default Workplace Policy" credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BIPL_STAFF_LIMITED_ACCESS_WEB credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BIPL_Production_Policy credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BIPL_LIMITED_ACCESS credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering URL-Alert credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BIPL_NT_GROUP credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BHILOSA_UF_HR credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BHILOSA_UF_Plant_Head credential-enforcement ip-user
  set vsys vsys1 profiles url-filtering BHILOSA_UF_HOD credential-enforcement ip-user
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath *//profile-group
  show config running xpath *//profiles/url-filtering
  show config running xpath *//profiles/custom-url-category
  ```

#### [M3] Management Plane Hardening, Password Policy & Public DNS Weaknesses
* **Location**: System / MGT Config (line 30461)
* **Evidence**:
  * MGT interface has no `<permitted-ip>` restriction.
  * Internal management profiles allow admin access from any IP: ethernet1/3 (zone `LAN`, profile `MGMT`, services=['https', 'ssh']).
  * Management web UI does not bind a hardened custom `<ssl-tls-service-profile>`.
  * System DNS uses public resolver(s) (`8.8.8.8` / `4.2.2.2`).
* **Impact**: Unrestricted internal management interfaces, weak password rotation/complexity, or reliance on public DNS resolvers widen the administrative attack surface and risk leaking internal DNS queries.
* **Remediation**:
  * Configure explicit `<permitted-ip>` allowlists on both the MGT interface and internal interface management profiles.
  * Enforce >=12-character password complexity across all 4 character classes with 60–90 day rotation and admin lockout.
  * Bind an explicit TLS 1.2/1.3 `ssl-tls-service-profile` to management and use internal enterprise DNS resolvers.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set deviceconfig system permitted-ip <entry-name> <mgmt-allowlist-ip>
  set network profiles interface-management-profile MGMT permitted-ip <allowlist-entry> <mgmt-host-ip>
  set deviceconfig system ssl-tls-service-profile <ssl-tls-service-profile>
  set deviceconfig system dns-setting servers primary <internal-dns-ip>
  set deviceconfig system dns-setting servers secondary <internal-dns-ip>
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath mgt-config
  show config running xpath deviceconfig/system
  show admins all
  show user all
  ```

#### [M4] IP Addressing, Host-Bit CIDRs, BGP Authentication & DHCP Anomalies
* **Location**: Interfaces / Virtual Router / DHCP (line 2698)
* **Evidence**:
  * Internal/non-WAN interface `tunnel.900` (zone `zone-to-branch`) uses **public IP space** `30.30.30.45/32`.
  * Internal/non-WAN interface `tunnel.901` (zone `zone-to-branch`) uses **public IP space** `30.30.30.233/32`.
  * Internal/non-WAN interface `tunnel.902` (zone `zone-to-branch`) uses **public IP space** `30.30.30.158/32`.
  * Internal/non-WAN interface `tunnel.903` (zone `zone-to-branch`) uses **public IP space** `30.30.30.135/32`.
  * Internal/non-WAN interface `tunnel.904` (zone `zone-to-branch`) uses **public IP space** `30.30.30.113/32`.
  * Internal/non-WAN interface `tunnel.905` (zone `zone-to-branch`) uses **public IP space** `30.30.30.234/32`.
  * Internal/non-WAN interface `tunnel.906` (zone `zone-to-branch`) uses **public IP space** `30.30.30.152/32`.
  * Internal/non-WAN interface `tunnel.907` (zone `zone-to-branch`) uses **public IP space** `30.30.30.147/32`.
  * Internal/non-WAN interface `tunnel.908` (zone `zone-to-branch`) uses **public IP space** `30.30.30.47/32`.
  * Internal/non-WAN interface `tunnel.909` (zone `zone-to-branch`) uses **public IP space** `30.30.30.236/32`.
* **Impact**: Using public IP ranges internally causes routing conflicts with real Internet prefixes; unauthenticated BGP sessions risk route injection; unlimited or empty DHCP scopes degrade IPAM hygiene.
* **Remediation**:
  * Migrate any non-WAN public IP ranges (e.g., `172.168.1.0/24`) to valid RFC 1918 subnets and fix typo IPs / host-bit CIDRs.
  * Configure BGP MD5/TCP-AO peer authentication and bounded DHCP lease timeouts.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set network interface <interface-type> tunnel.900 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.901 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.902 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.903 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.904 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.905 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.906 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.907 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.908 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.909 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.910 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.911 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.912 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.913 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.914 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.927 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.928 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.929 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.930 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.931 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> tunnel.932 layer3 ip <rfc1918-ip-object>
  set network interface <interface-type> loopback.901 layer3 ip <rfc1918-ip-object>
  set vsys vsys1 address LAN_IP ip-netmask 10.10.0.0/16
  set network virtual-router default protocol bgp peer-group branch_021201115171 peer Branch_021201115171 auth-profile <bgp-auth-profile>
  set network virtual-router default protocol bgp peer-group branch_021201115479 peer Branch_021201115479 auth-profile <bgp-auth-profile>
  set network virtual-router default protocol bgp peer-group branch_021201115422 peer Branch_021201115422 auth-profile <bgp-auth-profile>
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath network/interface
  show config running xpath *//address
  show config running xpath network/dhcp
  show config running xpath *//virtual-router
  show routing route
  ```

### Low Findings (2)

#### [L1] Configuration Bloat (71.4% Unused Addresses, Empty Zones & Stale Objects)
* **Location**: Addresses / Services / Zones (line 750)
* **Evidence**:
  * Unused Address Objects: **1048 of 1467 (71.4%)**.
  * Unused Address Groups: **22 of 39 (56.4%)**.
  * Unused Custom Services: **64 of 141 (45.4%)**.
  * Empty/unused security zones (8): `DMZ, ISP1_Wan, ISP2_WAN, ISP1_LAN, ISP2_LAN, zone-to-hub, zone-internet, zone-to-pa-hub`.
  * Empty local VPN user-groups (4): `Open_Group, Clientless_Open_Group, Director_Access, Executive_Access`.
* **Impact**: Large numbers of orphaned objects, empty zones, and disabled rules increase policy review complexity and risk accidental object reuse.
* **Remediation**:
  * Prune unused address objects, address groups, services, unused certificates, and empty zones/user-groups.
  * Remove permanently disabled rules after confirming retirement.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  delete vsys vsys1 address IP_192.168.1.73
  delete vsys vsys1 address IP_192.168.1.74
  delete vsys vsys1 address HO_network
  delete vsys vsys1 address HO_LAN
  delete vsys vsys1 address IT_HEMANT_PC_0_50
  delete vsys vsys1 address IT_Paloalto
  delete vsys vsys1 address IntellyZen_Subnet
  delete vsys vsys1 address LAN_NW
  delete vsys vsys1 address LOCAL_GW
  delete vsys vsys1 address Mail_Server
  delete vsys vsys1 address NAROLI_WAN
  delete vsys vsys1 address Naroli_LAN
  delete vsys vsys1 address RAKHOLI_LAN
  delete vsys vsys1 address Rakholi_RK
  delete vsys vsys1 address ADMIN_WIFI
  delete vsys vsys1 address-group Naroli_LAN_AutoAnyW
  delete vsys vsys1 address-group Remote_access_group
  delete vsys vsys1 address-group Remote_access_group_non_sap
  delete vsys vsys1 address-group SUSPECTED_IP
  delete vsys vsys1 address-group "FQDN Host Group"
  delete vsys vsys1 address-group BIPL_MANAGEMENT_FULL_ACCESS
  delete vsys vsys1 address-group BIPL_EXCISE_LIST
  delete vsys vsys1 address-group HR_IP
  delete vsys vsys1 address-group BIPL_COMMON_USER
  delete vsys vsys1 address-group IT_INFRA
  delete vsys vsys1 address-group BIPL_IT_USER
  delete vsys vsys1 address-group HO_ILL_GROUP
  delete vsys vsys1 address-group IT_Work_Group_Remote_Support
  delete vsys vsys1 address-group GUEST_1_DMZ
  delete vsys vsys1 address-group Malicious-IP-Block
  delete vsys vsys1 service 52001
  delete vsys vsys1 service 5220
  delete vsys vsys1 service BIPL_3200
  delete vsys vsys1 service BIPL_3210
  delete vsys vsys1 service BIPL_3220
  delete vsys vsys1 service BIPL_3299
  delete vsys vsys1 service BIPL_8020
  delete vsys vsys1 service BIPL_ARUBA_44300
  delete vsys vsys1 service BIPL_DR
  delete vsys vsys1 service BIPL_GMAIL_SMTP
  delete vsys vsys1 service BIPL_Mail
  delete vsys vsys1 service BIPL_POP
  delete vsys vsys1 service BIPL_POST30
  delete vsys vsys1 service BIPL_SMTP_NR
  delete vsys vsys1 service BIPL_VC
  delete vsys vsys1 zone DMZ
  delete vsys vsys1 zone ISP1_Wan
  delete vsys vsys1 zone ISP2_WAN
  delete vsys vsys1 zone ISP1_LAN
  delete vsys vsys1 zone ISP2_LAN
  delete vsys vsys1 zone zone-to-hub
  delete vsys vsys1 zone zone-internet
  delete vsys vsys1 zone zone-to-pa-hub
  delete shared local-user-database user-group Open_Group
  delete shared local-user-database user-group Clientless_Open_Group
  delete shared local-user-database user-group Director_Access
  delete shared local-user-database user-group Executive_Access
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath *//address
  show config running xpath *//address-group
  show config running xpath *//service
  show config running xpath *//zone
  ```

#### [L2] Missing Policy Documentation (63 of 98 Rules Lack Descriptions)
* **Location**: Security Rules (line 5794)
* **Evidence**:
  * **63 of 98** security rules have empty `<description>` fields.
* **Impact**: Undocumented firewall rules make audit traceability, ownership verification, and rule lifecycle retirement difficult.
* **Remediation**:
  * Populate `<description>` on all rules with business owner, purpose, and change ticket reference.
* **Recommended PAN-OS Commands** (run in `configure` mode; replace `<...>` placeholders):
  ```
  set vsys vsys1 rulebase security rules Test description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules Allow_Partner_Portal_Inbound description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules Test_Email description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules CHILLER_CP_6 description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules "UNUSUAL TRAFFIC BLOCK 173.18.24" description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules "SD-WAN-IP ALLOW" description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules IT_Work_1-1 description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules XDR_EDL_URL_BLOCK description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules ip-messanger description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules SD-WAN-TUNNLE description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy-1 description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules HO-NAROLI-Backup-Policy description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules Storage-block description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules Storage-url description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules YOUTUBE_ON_USER description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules PORTS_EXT description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules SAP_to_Proxy-2.71 description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules SAP_to_Proxy-deny description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules POY_PHONEX_AUTO_0.32 description <owner-purpose-ticket>
  set vsys vsys1 rulebase security rules gp_tata description <owner-purpose-ticket>
  commit
  ```
* **Troubleshooting / Verification Commands** (operational mode):
  ```
  show config running xpath *//rulebase/security/rules
  ```

---

## 4. Complete Security Rulebase Analysis Matrix

| # | Rule Name | From -> To | Action | App / Service | Profiles | Log Profile | Audit Verdict |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `Test` | `WAN -> WAN` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 2 | `Allow_Partner_Portal_Inbound` | `WAN -> LAN` | allow | `any / TCP-80 and 443` | `file-blocking:BHILOSA_FB, virus:BHILOSA_AV, spyware:BHILOSA_AS, vulnerability:BHILOSA_VP, wildfire-analysis:BHILOSA_WF` | `None` | Medium: Unlogged |
| 3 | `Test_Email` | `any -> any` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 4 | `CHILLER_CP_6` | `LAN -> WAN` | allow | `any / CP_6_CHILLER,service-https` | `None` | `None` | High: No Profiles & Unlogged |
| 5 | `UNUSUAL TRAFFIC BLOCK 173.18.24` | `LAN -> WAN` | deny | `any / application-default` | `None` | `None` | Deny (Unlogged) |
| 6 | `SD-WAN-IP ALLOW` | `zone-internal,zone-to-branch -> zone-internal,zone-to-branch` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 7 | `COUNTRY-BLOKING_INBOUND` | `any -> any` | deny | `any / any` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 8 | `COUNTRY-BLOKING_OUTBOUND-` | `any -> any` | deny | `any / any` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 9 | `IT_Work_1-1` | `LAN -> WAN` | allow | `any / any` | `file-blocking:strict file blocking, virus:BHILOSA_AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP, wildfire-analysis:BHILOSA_WF` | `None` | Medium: Unlogged |
| 10 | `DNS-sinkhole` | `any -> any` | deny | `any / any` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 11 | `MAGMT-IP` | `LAN -> WAN` | allow | `any / any` | `None` | `IoT Security Default Profile` | High: No Security Profiles |
| 12 | `XDR_EDL_URL_BLOCK` | `LAN -> WAN` | deny | `any / any` | `None` | `None` | Deny (Unlogged) |
| 13 | `Cortex-XDR` | `LAN -> WAN` | allow | `cortex-xdr,paloalto-traps,traps-management-service / application-default` | `Bhilosa-SG` | `None` | Medium: Unlogged |
| 14 | `AWS_192.168.1.37` | `VPN,zone-to-branch -> VPN,zone-to-branch` | allow | `any / any` | `BHILOSA_DEFAULT` | `None` | Medium: Unlogged |
| 15 | `ip-messanger` | `LAN,VPN,zone-to-branch,zone-to-hub -> LAN,VPN,zone-to-branch,zone-to-hub` | allow | `any / ip-mesanger` | `None` | `None` | High: No Profiles & Unlogged |
| 16 | `SD-WAN-TUNNLE` | `WAN -> WAN` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 17 | `HO-NAROLI-Backup-Policy-1` | `LAN -> WAN` | allow | `icmp,ping,ssh... / 2024` | `Bhilosa-SG` | `None` | Medium: Unlogged |
| 18 | `HO-NAROLI-Backup-Policy` | `WAN -> LAN` | allow | `icmp,ping,ssh... / 2024` | `Bhilosa-SG` | `None` | Medium: Unlogged |
| 19 | `Storage-block` | `LAN -> WAN` | deny | `adobe-cloud,amazon-aws-console,amazon-cloud-drive... / application-default` | `file-blocking:cloud storage` | `None` | Deny (Unlogged) |
| 20 | `Storage-url` | `LAN -> WAN` | deny | `any / application-default` | `None` | `None` | Deny (Unlogged) |
| 21 | `YOUTUBE_ON_USER` | `LAN -> WAN` | allow | `youtube / application-default` | `file-blocking:basic file blocking, virus:bhilosa-AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP` | `None` | Medium: Unlogged |
| 22 | `WP_YT_BLOCK_APP` | `LAN -> WAN` | deny | `instagram,teamviewer,teamviewer-web... / application-default` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 23 | `WP_YT_BLOCK_URL` | `LAN -> WAN` | deny | `facebook,instagram,linkedin... / application-default` | `Bhilosa-SG_URL-WP_YT_Block` | `IoT Security Default Profile` | Explicit Deny |
| 24 | `POSTMASTER` | `LAN -> WAN` | allow | `any / imap,tcp_465,tcp_995` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 25 | `PORTS_EXT` | `LAN,SSL_VPN,VPN -> WAN` | allow | `any / PORT_25_587_465,PORT_25_587_465_UDP` | `IT_Work` | `IoT Security Default Profile` | Pass / Monitored |
| 26 | `SAP_to_Proxy-2.71` | `LAN -> WAN` | allow | `any / any` | `url-filtering:Bhilosa-Default_URL, file-blocking:Bhilosa-Default_File, virus:BHILOSA_AV, spyware:BHILOSA_AS, vulnerability:BHILOSA_VP, wildfire-analysis:BHILOSA_WF` | `None` | Medium: Unlogged |
| 27 | `SAP_to_Proxy-deny` | `LAN -> WAN` | deny | `any / any` | `None` | `None` | Deny (Unlogged) |
| 28 | `POY_PHONEX_AUTO_0.32` | `WAN -> LAN` | allow | `any / application-default` | `None` | `IoT Security Default Profile` | High: No Security Profiles |
| 29 | `gp_tata` | `any -> WAN` | allow | `any / gp_tata,service-https` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 30 | `STOP CCTV RANGE` | `LAN -> LAN` | deny | `any / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Explicit Deny |
| 31 | `Full internet` | `LAN -> WAN` | allow | `any / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 32 | `BING_and_MSN_BLOCK` | `LAN -> WAN` | deny | `any / application-default` | `None` | `None` | Deny (Unlogged) |
| 33 | `BIPL_O365_NEW` | `LAN -> WAN` | allow | `any / any` | `virus:BHILOSA_AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP` | `None` | Medium: Unlogged |
| 34 | `BIPL_O365_NEW_block` | `LAN -> WAN` | drop | `any / BIPL_IMAP,BIPL_SMTP,service-https` | `virus:BHILOSA_AV` | `None` | Medium: Unlogged |
| 35 | `Gmail_FQDN` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 36 | `Gmail_993` | `LAN -> WAN` | allow | `gmail,imap,pop3... / imap,tcp_465,tcp_995` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 37 | `Any Desk_TeamViewer_allow` | `LAN -> WAN` | allow | `anydesk,teamviewer,teamviewer-web... / application-default` | `WK_CK_INTERFACE_PC` | `IoT Security Default Profile` | Pass / Monitored |
| 38 | `Anydesk_allow` | `LAN -> WAN` | allow | `anydesk,ssl,teamviewer... / Anydesk_6568` | `WK_CK_INTERFACE_PC` | `IoT Security Default Profile` | Pass / Monitored |
| 39 | `Yaho-mail` | `LAN -> WAN` | allow | `yahoo-mail / application-default` | `file-blocking:Bhilosa-Default_File, virus:bhilosa-AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP` | `None` | Shadowed by #9 |
| 40 | `Any Desk_TeamViewer-Block` | `LAN -> WAN` | deny | `aol-messageboard-posting,ethercat-mailbox-data,facebook... / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Explicit Deny |
| 41 | `Anydesk-Block` | `LAN -> WAN` | deny | `facebook,instagram,ssl... / Anydesk_6568` | `Bhilosa-SG` | `IoT Security Default Profile` | Bypassed (Svc=Anydesk_6568) |
| 42 | `IT_Work_1` | `LAN -> WAN` | allow | `any / any` | `User_Group` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 43 | `Management_Internet` | `LAN -> WAN` | allow | `any / any` | `None` | `IoT Security Default Profile` | High: No Security Profiles |
| 44 | `SAP_EXCISE_LEAGLE` | `LAN -> WAN` | allow | `any / any` | `None` | `IoT Security Default Profile` | High: No Security Profiles |
| 45 | `HR_NAUKRI` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-HR_Naukri` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 46 | `HO_SPINE` | `LAN -> WAN` | allow | `any / any` | `HO_SPINE` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 47 | `WK_CK_INTERFACE_PC` | `LAN -> any` | allow | `any / any` | `User_Group` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 48 | `Automation` | `LAN -> WAN` | allow | `any / any` | `Automation` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 49 | `User_Group` | `LAN -> WAN` | allow | `any / any` | `User_Group` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 50 | `HR_Internet-1-App` | `LAN -> WAN` | allow | `HR_Internet-1-App / any` | `Bhilosa-SG-_HR` | `IoT Security Default Profile` | Pass / Monitored |
| 51 | `HOD_Internet` | `LAN -> WAN` | allow | `any / any` | `User_Group` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 52 | `Excies_Internet` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-SG-Excies` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 53 | `BIPL_WiFi` | `LAN -> WAN` | allow | `any / any` | `BIPL_WiFi` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 54 | `Devlopment APP API access for Leap India` | `WAN -> LAN` | allow | `any / service-https,tcp-8001,UDP-8001` | `None` | `None` | High: No Profiles & Unlogged |
| 55 | `Devlopment APP API access for Leap India-2.71` | `WAN -> LAN` | allow | `any / service-https,TCP-8002,UDP-8002` | `None` | `None` | High: No Profiles & Unlogged |
| 56 | `Plant Head_Internet` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-SG-Plant Head` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 57 | `Clientless` | `LAN -> WAN` | allow | `any / any` | `Clientless` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 58 | `gmail_control` | `LAN -> WAN` | allow | `gmail,google-base,google-drive-web... / any` | `Gmail Control` | `IoT Security Default Profile` | Pass / Monitored |
| 59 | `GlobalProtect_TATA` | `WAN -> WAN` | allow | `ike,paloalto-cloud-identity,paloalto-device-telemetry... / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 60 | `LAN_TO_LAN_BLOCK` | `LAN -> LAN` | deny | `any / application-default` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 61 | `LAN_TO_LAN_BLOCK-1` | `LAN -> LAN` | deny | `any / application-default` | `None` | `IoT Security Default Profile` | Explicit Deny |
| 62 | `GUEST_TO_WAN` | `LAN -> WAN` | allow | `any / any` | `url-filtering:Bhilosa-Default_URL, file-blocking:Bhilosa-Default_File, virus:bhilosa-AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 63 | `SSL_VPN_Accelyrpa` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 64 | `SSL_VPN_SAP` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 65 | `SSL_VPN_SAP_HANA_SRV` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 66 | `SSL_VPN_Acgermany` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 67 | `SSL_VPN_HRMS` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 68 | `SSL_VPN_Automha` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 69 | `SSL_VPN_IT` | `SSL_VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 70 | `Wan TO Wan` | `WAN -> WAN` | allow | `any / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 71 | `PA updates` | `LAN -> any` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 72 | `PAnorama_VPN` | `LAN,VPN -> LAN,VPN` | allow | `any / any` | `file-blocking:strict file blocking, virus:bhilosa-AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP, wildfire-analysis:BHILOSA_WF` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 73 | `LAN_DNS` | `LAN -> LAN` | allow | `dns / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Shadowed by #72 |
| 74 | `LAN_VPN-1` | `LAN -> VPN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Shadowed by #72 |
| 75 | `VPN_LAN` | `VPN -> LAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Shadowed by #72 |
| 76 | `DMZ_VPN` | `DMZ -> VPN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 77 | `DNS` | `LAN -> WAN` | allow | `dns / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 78 | `DNS-1` | `LAN -> WAN` | allow | `dns / application-default` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 79 | `Fullaccess` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 80 | `Fullaccess_Surat_firewall` | `LAN -> WAN` | allow | `any / any` | `Bhilosa-SG` | `IoT Security Default Profile` | Medium: Any App/Svc |
| 81 | `SAP_BACKUP_FTP` | `WAN -> LAN` | allow | `any / SAP_BACKUP` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 82 | `Accely_SAP_N_8.42_Loopback` | `LAN -> LAN,WAN` | allow | `any / Accely_A_P_SAP_8.42` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 83 | `SAP_SRV_2.72` | `WAN -> LAN,WAN` | allow | `any / LEAP-INDIA` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 84 | `SAP_SRV_2.71` | `WAN -> LAN,WAN` | allow | `any / SAP_SRV_2.71` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 85 | `SAP_DEV_SRV_2.80` | `WAN -> LAN,WAN` | allow | `any / SAP_DEV_SRV_2.80` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 86 | `SAP_SRV_2.70` | `WAN -> LAN,WAN` | allow | `any / SAP_SRV_2.70` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 87 | `BIPL_SAP_SUSE` | `LAN -> WAN` | allow | `any / service-http,service-https` | `url-filtering:BIPL_SUSE_SAP, virus:BHILOSA_AV, spyware:Bhilosa-AS, vulnerability:BHILOSA_VP, wildfire-analysis:BHILOSA_WF` | `None` | Medium: Unlogged |
| 88 | `BIPL_SAP_UBUNTU_ALLOWED` | `LAN -> WAN` | allow | `any / service-http,service-https` | `url-filtering:BIPL_UBUNTU, virus:BHILOSA_AV, spyware:Bhilosa-AS, vulnerability:BHILOSA_VP, wildfire-analysis:BHILOSA_WF` | `None` | Medium: Unlogged |
| 89 | `NVR_WAN_ETP_AC_4.32_Inobund-1` | `WAN -> LAN,WAN` | allow | `any / NVR_WAN_ETP_AC_4.32` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 90 | `Webmail_Access_Auto1` | `WAN -> LAN,WAN` | allow | `any / Webmail_Access` | `Bhilosa-SG` | `IoT Security Default Profile` | Pass / Monitored |
| 91 | `panorama-test` | `WAN -> LAN` | allow | `panorama,ssl / panorama,service-https` | `virus:bhilosa-AV, spyware:Bhilosa-AS, vulnerability:Bhilosa-VP, wildfire-analysis:Bhilosa-WF` | `None` | Medium: Unlogged |
| 92 | `SD-WAN-BGP` | `zone-internal,zone-to-branch -> WAN,zone-internal,zone-to-branch` | allow | `bgp,icmp / any` | `None` | `None` | High: No Profiles & Unlogged |
| 93 | `Trust-To-Internet` | `LAN,zone-internal -> zone-internet` | allow | `any / application-default` | `None` | `None` | High: No Profiles & Unlogged |
| 94 | `Trust-To-Branch` | `LAN,zone-to-branch -> LAN,zone-to-branch` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 95 | `Hub-To-Hub` | `zone-to-hub -> zone-to-hub` | allow | `any / any` | `None` | `None` | High: No Profiles & Unlogged |
| 96 | `Solman_Server_to_SAP` | `LAN -> WAN` | allow | `any / any` | `BHILOSA_DEFAULT` | `None` | Medium: Unlogged |
| 97 | `PartnerPortal` | `WAN -> LAN` | allow | `any / PartnerPortal` | `Bhilosa-SG` | `None` | Medium: Unlogged |
| 98 | `Clean_UP` | `any -> any` | deny | `any / any` | `None` | `IoT Security Default Profile` | Explicit Deny |