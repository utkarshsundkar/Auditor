# Cisco Firepower Threat Defense (FTD) Security Audit & Compliance Report

**Target Configuration**: [`Cisco FTD running config`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config)  
**Device**: Cisco Firepower 2140 (`firepower`)  
**OS Version**: FX-OS `v2.14.1` (build 167) / FTD `v7.4.2` (build 172)  
**Management**: Cisco Firepower Management Center (FMC)  
**Policy Name**: `LTFS MUM DC ACL Policy`  
**Total Rules Analyzed**: 2,479 ACL Lines, 102 NAT Rules, 3,825 Network Objects  

---

## Executive Summary

An in-depth configuration and security posture audit was conducted on the Cisco Firepower Threat Defense (FTD) appliance (`firepower`). The audit identified multiple critical vulnerabilities that compromise both the administrative management plane and perimeter security defenses.

```mermaid
pie title Security Findings by Severity
    "Critical" : 2
    "High Risk" : 3
    "Medium Risk" : 2
    "Hygiene / Low" : 1
```

> [!CAUTION]
> **Most Urgent Risks**:
> 1. **Default Action Bypass**: Unmatched traffic involving sensitive security zones (**`HSM_PROD`**, **`HSM_UAT`**, and **`NEW_SDWAN_HUB`**) bypasses an incomplete manual "Clean Up" rule and is **unconditionally permitted** by the FMC Default Action rule (`permit ip any any`).
> 2. **Inactive Threat Intelligence**: Three blacklists containing 39 known malicious IPs (`malicious-ip-block`, `-1`, `-2`) are defined but **never referenced in any active rule**.
> 3. **Unprotected Inbound Web/DNS Access**: External internet hosts can initiate HTTPS and DNS sessions to **any internal host** in `INSIDE_ZONE`.
> 4. **Public Administrative Exposure**: Administrative HTTP web server listeners are enabled on the public `INTERNET_WAN` interface.

---

## 1. Device Profile & System Configuration

| Parameter | Detected Value | Audit Assessment |
| :--- | :--- | :--- |
| **Hostname** | `firepower` | Standard identifier |
| **Hardware Platform** | Cisco FPR-2140 | 16 CPU cores (MIPS 1800 MHz), 13,673 MB RAM |
| **Serial Number** | `JAD2116037U` | Active chassis serial |
| **Operating System** | FX-OS `v2.14.1` / FTD `v7.4.2` | Lina dataplane + Snort 3 engine |
| **Management Architecture** | Cisco FMC Orchestrated | Policy: `LTFS MUM DC ACL Policy` |
| **High Availability (HA)** | **Active / Standby** | Primary unit on `Ethernet1/12` (`5.5.5.0/30`), IPsec encrypted |
| **NTP Servers** | **None** | 🔴 **Critical Missing Control** (Clock drift risk) |
| **SNMP Configuration** | **SNMPv3 Priv** (SHA / AES-128) | Compliant (User: `SOLARWINDSMONITOR`, 0 cleartext communities) |
| **Local Password Hashing** | PBKDF2 (`enable password`) | Compliant salted hashing |
| **NetFlow / Telemetry** | `flow-export` to `10.3.24.76` | Enabled (Create, Deny, Teardown, Update) |

---

## 2. Network Topology & Zone Architecture

```mermaid
graph TD
    WAN["INTERNET_WAN (Ethernet1/1 - 121.243.105.234/28)"]
    INSIDE["INSIDE_ZONE (Ethernet1/2 - 10.3.10.218/28)"]
    HSMPROD["HSM_PROD (Ethernet1/3 - 192.168.100.1/29)"]
    HSMUAT["HSM_UAT (Ethernet1/4 - 192.168.100.9/29)"]
    SDWAN["NEW_SDWAN_HUB (Ethernet1/5 - 10.166.26.28/28)"]
    VTI["INTERNET_WAN_static_vti_1 (Tunnel1)"]
    FAILOVER["LAN-FAILOVER (Ethernet1/12 - 5.5.5.1/30)"]

    FW(("Cisco FTD 2140"))
    WAN --- FW
    INSIDE --- FW
    HSMPROD --- FW
    HSMUAT --- FW
    SDWAN --- FW
    VTI --- FW
    FAILOVER --- FW
```

### Security Zone Overview

| Zone / Interface | Assigned Interface | Primary IP / Standby IP | Sec-Level | Risk Level |
| :--- | :--- | :--- | :---: | :--- |
| `INTERNET_WAN` | `Ethernet1/1` | `121.243.105.234` / `121.243.105.235` (/28) | 0 | 🔴 High (HTTP enabled, default route) |
| `INSIDE_ZONE` | `Ethernet1/2` | `10.3.10.218` / `10.3.10.219` (/28) | 0 | 🟠 Medium (PBR Route-Map enabled) |
| `HSM_PROD` | `Ethernet1/3` | `192.168.100.1` / `192.168.100.2` (/29) | 0 | 🔴 High (Exposed to fallback permit) |
| `HSM_UAT` | `Ethernet1/4` | `192.168.100.9` / `192.168.100.10` (/29) | 0 | 🔴 High (Exposed to fallback permit) |
| `NEW_SDWAN_HUB` | `Ethernet1/5` | `10.166.26.28` / `10.166.26.29` (/28) | 0 | 🔴 High (Exposed to fallback permit) |
| `LAN-FAILOVER` | `Ethernet1/12` | `5.5.5.1` / `5.5.5.2` (/30) | — | 🟢 Low (Encrypted HA heartbeat) |
| `INTERNET_WAN_static_vti_1` | `Tunnel1` | Unnumbered | 0 | 🟠 Medium (VTI Tunnel) |

---

## 3. Critical & High Security Findings

### 🔴 Finding 1: Fallback Default Permit Rule Bypasses Incomplete Cleanup
* **Location**: [Lines 19241–19254](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L19241-L19254)
* **Mechanics**:
  The FMC Access Control Policy contains a default action rule configured to permit traffic:
  ```cisco
  access-list CSM_FW_ACL_ remark rule-id 268434433: ACCESS POLICY: LTFS MUM DC ACL Policy - Default
  access-list CSM_FW_ACL_ remark rule-id 268434433: L4 RULE: DEFAULT ACTION RULE
  access-list CSM_FW_ACL_ advanced permit ip any any rule-id 268434433
  ```
  Immediately preceding this, a manual rule named `Clean Up` (rule-id `268440608`) drops unmatched traffic between `INTERNET_WAN`, `INTERNET_WAN_static_vti_1`, and `INSIDE_ZONE`. However, this cleanup rule **does not include** `HSM_PROD`, `HSM_UAT`, or `NEW_SDWAN_HUB`.
* **Impact**:
  Any traffic to or from the Hardware Security Modules or SD-WAN Hub that does not hit an explicit earlier rule falls through and is **unconditionally permitted** by `permit ip any any`.
* **Remediation**:
  * Change the FMC Access Control Policy Default Action from `Trust` / `Network Discovery` to **`Block All Traffic`**.
  * If keeping manual cleanup rules, ensure all interfaces and zones are accounted for.

---

### 🔴 Finding 2: Inactive Threat Intelligence Blacklists (Unreferenced Object Groups)
* **Location**: [Line 8899](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L8899), [Line 10954](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L10954), [Line 14107](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L14107)
* **Mechanics**:
  Three explicit threat intelligence blocklist groups are defined with 39 known malicious public IPs:
  * `malicious-ip-block` (e.g., `66.240.205.34`, `1.1.224.220`, `91.234.62.186`, ...)
  * `malicious-ip-block-1` (e.g., `65.48.219.163`, `51.9.198.243`, ...)
  * `malicious-ip-block-2` (e.g., `67.3.162.191`, `122.231.133.121`, ...)
* **Impact**:
  Analysis proves that **none of these three object groups are referenced in any active ACL rule or FMC security policy**. Traffic to/from these malicious IPs is **not blocked**.
* **Remediation**:
  * Create a top-priority rule in FMC to drop bidirectional traffic matching these three object groups with logging enabled.

---

### 🟠 Finding 3: Inbound Access from Internet to All Inside Hosts on HTTPS & DNS
* **Location**: [Lines 16997–17004](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L16997-L17004)
* **Mechanics**:
  ```cisco
  access-list CSM_FW_ACL_ advanced permit tcp ifc INTERNET_WAN any ifc INSIDE_ZONE any object-group HTTPS rule-id 268453898
  access-list CSM_FW_ACL_ advanced permit tcp ifc INTERNET_WAN any ifc INSIDE_ZONE any object-group DNS_over_TCP rule-id 268453898
  access-list CSM_FW_ACL_ advanced permit udp ifc INTERNET_WAN any ifc INSIDE_ZONE any object-group DNS_over_UDP rule-id 268453898
  ```
* **Impact**:
  Unrestricted destination (`ifc INSIDE_ZONE any`). External internet hosts can initiate HTTPS (443) and DNS (53) traffic to any internal host IP in the inside zone.
* **Remediation**:
  * Replace `any` destination with an explicit object group of authorized public DMZ servers or load balancers.

---

### 🟠 Finding 4: Administrative HTTP Web Server Exposed to Public Internet
* **Location**: [Lines 20977–20978](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L20977-L20978)
* **Mechanics**:
  ```cisco
  http 122.15.102.145 255.255.255.255 INTERNET_WAN
  http 14.141.199.138 255.255.255.255 INTERNET_WAN
  ```
* **Impact**:
  Firewall administrative web interface listeners are bound to the external `INTERNET_WAN` interface for public IP addresses. Exposes administrative login endpoints directly to WAN probing and web-layer vulnerabilities.
* **Remediation**:
  * Remove external HTTP bindings. Enforce management access via internal IP addresses or out-of-band management interface.

---

### 🟠 Finding 5: Missing NTP (Network Time Protocol) Configuration
* **Location**: Global configuration
* **Mechanics**:
  Zero `ntp` commands exist in the configuration.
* **Impact**:
  Without clock synchronization, device clock drift causes certificate validation failures (TLS/IKEv2), invalidates forensic log ordering, and can desynchronize HA telemetry.
* **Remediation**:
  * Configure redundant internal NTP servers (e.g. `ntp server <internal_ntp_ip>`).

---

## 4. Medium & Hygiene Findings

| Finding | Details | Remediation |
| :--- | :--- | :--- |
| **Weak Crypto: DH Group 5** | [Lines 20436](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L20436) and [20914](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L20914) use **Diffie-Hellman Group 5** (1536-bit MODP) in `crypto ikev2 policy 2` and crypto map peer `103.90.68.219`. | Upgrade to DH Group 14 (2048-bit) or DH Group 19/21 (ECDH 256/384-bit). |
| **Legacy IKEv1 & SHA-1 in IPsec** | [Line 20427](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L20427) (`CSM_TS_2`) uses `esp-aes esp-sha-hmac` and IKEv1 for peer `13.232.170.71`. | Migrate peer to IKEv2 with SHA-256 integrity (`sha-256`). |
| **Prefilter Deep Inspection Bypass** | [Lines 757–764](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/Cisco%20FTD%20running%20config#L757-L764) have `advanced trust` rules for `bypassmicrosoft` and host `10.3.6.17`, bypassing Snort IPS entirely. | Verify that these bypasses are strictly necessary and cannot be handled with regular SSL decryption rules. |
| **Unreferenced Object Groups** | 9 network object groups are completely unreferenced across all policies (e.g. `DR_PIM`, `DC_PIM`, `SFDC_IPS_302059`, `Group_LTFS_DR_Subnets`, `GoogleSMTP`, `SOLARWINDS_ILL_PING`). | Clean up legacy/unused groups in FMC to streamline policy compilation. |

---

## 5. Summary Policy Rule Analysis Matrix

| # | Rule-ID / Rule Name | From $\rightarrow$ To | Action | Protocol / Service | Source / Destination | Log Setting | Status |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `268466277`: `bypassmicrosoft` | `INSIDE_ZONE` $\rightarrow$ `INTERNET_WAN` | **Trust** | IP / Any | `10.32.8.90` $\rightarrow$ FMC Inline Dst | `event-log both` | Fastpath Bypass (No Snort) |
| 2 | `268467265`: `BYpass for 10.3.6.17` | `INSIDE_ZONE` $\rightarrow$ `INTERNET_WAN` | **Trust** | TCP / HTTPS | FMC Inline Src $\rightarrow$ `any` | `event-log flow-end` | Fastpath Bypass (No Snort) |
| 3 | `268466202`: `HSM Admin Access` | `INSIDE_ZONE` $\rightarrow$ `HSM_PROD` | Allow | TCP / SSH, ICMP | FMC Inline Src $\rightarrow$ FMC Inline Dst | Default | Specific HSM Management |
| 4 | `268466222`: `HSM UAT Services` | `INSIDE_ZONE` $\rightarrow$ `HSM_UAT` | Allow | TCP / 1792, 8443, 9000-03 | FMC Inline Src $\rightarrow$ `192.168.100.11` | Default | Specific HSM Services |
| 5 | `268467249`: `SDWAN Bhopal Inbound` | `NEW_SDWAN_HUB` $\rightarrow$ `INSIDE_ZONE` | Allow | IP / Any | `SDWAN_bhopal_testroute` $\rightarrow$ `any` | Default | Hub Inbound Route |
| 6 | `268467250`: `SDWAN Bhopal Outbound`| `INSIDE_ZONE` $\rightarrow$ `NEW_SDWAN_HUB` | Allow | IP / Any | `any` $\rightarrow$ `SDWAN_bhopal_testroute` | Default | Hub Outbound Route |
| 7 | `268447768`: `Block SSH to WAN` | `INSIDE_ZONE` $\rightarrow$ `INTERNET_WAN` | **Deny** | TCP / SSH | `10.3.11.30` $\rightarrow$ `180.151.3.235` | `event-log flow-start` | Explicit Deny Rule |
| 8 | `268453898`: `Geo_Location_SSL_DNS` | `INTERNET_WAN` $\rightarrow$ `INSIDE_ZONE` | Allow | TCP, UDP / HTTPS, DNS | `any` $\rightarrow$ **`any`** | Default | 🔴 **Overly Permissive Inbound** |
| 9 | `268440592`: `Geo Location Block` | `INTERNET_WAN` $\rightarrow$ `INSIDE_ZONE` | Allow* | IP / Any | `any` $\rightarrow$ `any` | Default | Lina Permit to Snort L7 |
| 10 | `268440608`: `Clean Up` | `INTERNET_WAN`, `INSIDE_ZONE` | **Deny** | IP / Any | `any` $\rightarrow$ `any` | `event-log flow-start` | Incomplete (Missing HSM/SDWAN) |
| 11 | `268434433`: `DEFAULT ACTION RULE` | **All Zones** | **Allow** | **IP / Any** | **`any` $\rightarrow$ `any`** | Default | 🔴 **Critical Fallback Permit** |

---

## 6. Prioritized Action Checklist

1. [ ] **Update FMC Default Action**: Change FMC Access Control Policy Default Action from Permit/Trust to **Block All Traffic** immediately.
2. [ ] **Activate Malicious IP Blacklists**: Bind `malicious-ip-block`, `malicious-ip-block-1`, and `malicious-ip-block-2` into a mandatory top-priority drop rule in FMC.
3. [ ] **Restrict Inbound WAN-to-Inside Access**: Restrict Rule `268453898` destination from `INSIDE_ZONE any` to specific DMZ or proxy server IPs.
4. [ ] **Disable External HTTP Management**: Remove public IPs `122.15.102.145` and `14.141.199.138` from `http ... INTERNET_WAN`.
5. [ ] **Configure NTP Synchronization**: Add redundant internal NTP servers in FMC platform settings.
6. [ ] **Upgrade IPsec Crypto Profiles**: Coordinate with VPN peer `103.90.68.219` to upgrade DH Group 5 to DH Group 14 or 19/21.
7. [ ] **Migrate Legacy IKEv1 Tunnels**: Upgrade peer `13.232.170.71` from IKEv1/SHA-1 to IKEv2/SHA-256.
8. [ ] **Prune Unused Object Groups**: Remove the 9 unreferenced network groups from FMC.
