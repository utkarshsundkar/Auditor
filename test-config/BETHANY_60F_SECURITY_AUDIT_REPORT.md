# Fortinet FortiGate-60F Security Audit & Compliance Report

**Target Configuration**: [`BETHANY-60F_7-4_2795_202610051327.conf`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf)  
**Device**: Fortinet FortiGate-60F (`BETHANY-60F`)  
**FortiOS Version**: `7.4.8` (build `2795`)  
**Audit Date**: October 2026  
**Total Rules Analyzed**: 27 Firewall Policies, 12 Virtual IPs (VIPs / DNAT), 15 Interfaces, 50+ Address Objects  

---

## Executive Summary

An in-depth configuration and security posture audit was conducted on the Fortinet FortiGate-60F firewall (`BETHANY-60F`). The audit identified multiple critical vulnerabilities that compromise both the administrative management plane and perimeter security defenses.

```mermaid
pie title Security Findings by Severity
    "Critical" : 5
    "High Risk" : 5
    "Medium Risk" : 3
    "Hygiene / Low" : 2
```

> [!CAUTION]
> **Most Urgent Risks**:
> 1. **Zero Intrusion Prevention (IPS) System-Wide**: Not a single firewall policy (inbound or outbound) has an IPS sensor or Application Control profile attached. Exploit payloads, known CVE attacks, and brute-force attempts bypass inspection entirely.
> 2. **Direct Internet Exposure of Sensitive Medical & Auth Systems**: Inbound DNAT port forwardings for **Philips Cathlab Medical Device (SSH/HTTPS)**, **RADIUS Authentication (Port 1812)**, **HRMS Web (Port 80)**, and internal application servers are exposed to `all` public Internet IP addresses without source restrictions.
> 3. **Unprotected Remote Access SSL-VPN**: Remote access SSL-VPN is accessible to the public Internet with default factory certificates (`Fortinet_Factory`), SSL Web Mode enabled, and multiple local accounts (`guest`, `test`, `test1`, `radius`, `Scorg`, `HIS`) authenticated via basic passwords with **zero Multi-Factor Authentication (MFA)**.
> 4. **Inverted "Block" Rules Permitting Traffic**: Multiple rules intended to block traffic (Policy 12 `BLOCK GEOGRAPHIC TRAFFIC`, Policy 15 `Internet_Blocked`, Policy 20 `YouTube_Blocked`) have their action misconfigured to **`accept`**.
> 5. **Extensive Logging Blind Spots**: Key inbound services (Policies 8, 16, 26) and the primary outbound LAN-to-WAN policy (Policy 29) have **logging explicitly disabled** (`set logtraffic disable`).

---

## 1. Device Profile & System Configuration

| Parameter | Detected Value | Audit Assessment |
| :--- | :--- | :--- |
| **Hostname** | `BETHANY-60F` | Standard hospital asset identifier |
| **Model** | Fortinet FortiGate-60F (`FGT60F`) | Desktop NGFW with SOC4 ASIC |
| **FortiOS Version** | `7.4.8` (build `2795`) | Current 7.4 maintenance release |
| **Timezone** | `Asia/Kolkata` | Correct regional setting |
| **Geolocation** | `19.075980, 72.877660` (Mumbai) | Location coordinates configured |
| **High Availability (HA)** | **Disabled** | Single Point of Failure (SPOF) |
| **Admin Web Port** | `HTTPS: 4488` | Non-default administrative port |
| **Admin Timeout** | **`480 minutes` (8 hours)** | 🔴 **Critical Risk** (Benchmark is 10–15 mins; risk of session hijacking) |
| **DNS Resolvers** | `8.8.8.8` / `4.2.2.2` | Public resolvers utilized instead of enterprise DNS |
| **NTP Service** | `ntpsync enable`, `server-mode enable` | Synchronized, acting as local NTP server |
| **Password Policy** | **None** | 🔴 **Critical Missing Control** (No password complexity enforced) |
| **Central Logging (FAZ/Syslog)** | **Disabled / Unconfigured** | 🔴 **Critical Missing Control** (Local memory logging only; no off-box audit trail) |

---

## 2. Network Topology & Zone Architecture

```mermaid
graph TD
    WAN1["wan1: Hathway (125.99.51.74/30)<br>Secondary: 60.254.15.149/24"]
    WAN2["wan2: Airtel (PPPoE)"]
    WAN3["internal3: AIRTEL_NEW (122.179.143.31/24)"]
    
    FW(("FortiGate-60F Firewall"))
    
    LAN["internal2: LAN (192.168.0.10/23)<br>192.168.0.1 - 192.168.1.254"]
    DMZ["dmz: DMZ (10.10.10.1/24)"]
    SSL["ssl.root: SSL-VPN Tunnel Pool<br>(10.212.134.200 - 210)"]
    FLINK["fortilink: FortiSwitch Link (169.254.1.1/24)"]

    WAN1 --- FW
    WAN2 --- FW
    WAN3 --- FW
    FW --- LAN
    FW --- DMZ
    FW --- SSL
    FW --- FLINK
```

### Security Zone Overview

| Zone / Interface | Assigned Interface | Primary IP / Subnet | Administrative Access Allowed | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| `wan1` | `wan1` (`Hathway`) | `125.99.51.74/30`<br>Sec: `60.254.15.149/24` | `ping`, `fabric` | 🟢 Low (No management on WAN) |
| `wan2` | `wan2` (`Airtel`) | `PPPoE` | `ping`, `fabric`, `speed-test` | 🟢 Low |
| `internal3` | `internal3` (`AIRTEL_NEW`) | `122.179.143.31/24` | `ping`, `fabric` | 🟢 Low |
| `internal2` | `internal2` (`LAN`) | `192.168.0.10/23` | `ping`, `https`, `fabric` | 🟠 Medium (Internal management access) |
| `dmz` | `dmz` (`DMZ`) | `10.10.10.1/24` | `ping`, `https`, `fabric` | 🟠 Medium (DMZ gateway) |
| `ssl.root` | `ssl.root` (`SSL VPN Interface`) | Dynamic Pool (`10.212.134.200-210`) | Routed to `internal2` | 🔴 High (Unrestricted LAN access) |
| `fortilink` | `fortilink` | `169.254.1.1/24` | `ping`, `fabric` | 🟢 Low (Dedicated switch link) |

---

## 3. Critical & High Security Findings

### 🔴 Finding 1: System-Wide Absence of Intrusion Prevention (IPS) & Application Control
* **Location**: [Firewall Policies 1–31](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15115-L15479)
* **Mechanics**:
  Inspection of all 27 active and disabled firewall policies reveals that `ips-sensor` is **not configured on any rule**. `application-list` is similarly absent across the entire firewall configuration:
  ```fortios
  config firewall policy
      edit 25
          set name "HRM _SENSYS_PORT_80"
          set srcintf "virtual-wan-link"
          set dstintf "internal2"
          set action accept
          set srcaddr "all"
          set dstaddr "HRM SENSYS"
          set service "ALL"
          # utm-status is disabled; no ips-sensor, no application-list
      next
  ```
* **Impact**:
  1. Any exploit payload targeting known vulnerabilities in Apache, IIS, PHP, or medical systems passing through inbound VIPs will not be inspected or blocked.
  2. Outbound malware beaconing, C2 channels, DNS tunneling, and cryptominers are not detected or blocked at Layer 7.
* **Remediation**:
  * Apply a tuned `ips-sensor` (e.g., `default` or `protect_client` / `protect_server`) and `application-list` to all inbound VIP policies and outbound LAN policies.

---

### 🔴 Finding 2: Direct Internet Exposure of Sensitive Medical & Authentication Systems
* **Location**: [Policy 30 (Lines 15455–15466)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15455-L15466) and [Policy 26 (Lines 15430–15440)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15430-L15440)
* **Mechanics**:
  In Policy 30, the Philips Cathlab medical device (`192.168.0.187`) has SSH and HTTPS forwarded from WAN with source address set to `all`:
  ```fortios
  config firewall policy
      edit 30
          set name "Cathlab_Phillips_VIP_TCP"
          set srcintf "virtual-wan-link"
          set dstintf "internal2"
          set action accept
          set srcaddr "all"
          set dstaddr "Cathlab_Phillips_TCP"
          set service "SSH" "HTTPS"
      next
  ```
  In Policy 26, the internal RADIUS authentication server (`192.168.1.118:1812`) is exposed to `all` Internet IPs with **logging disabled**.
* **Impact**:
  1. Critical medical IoT infrastructure is exposed to external automated SSH/HTTPS brute-force attacks and unpatched firmware vulnerabilities.
  2. Public access to RADIUS allows remote attackers to conduct password-spraying and offline dictionary attacks against enterprise user credentials without generating firewall logs.
* **Remediation**:
  * Restrict source address (`srcaddr`) in Policy 30 and Policy 26 to specific authorized vendor/branch public IP addresses only. Never permit `all` source addresses to internal medical or authentication endpoints.

---

### 🔴 Finding 3: Insecure Remote Access SSL-VPN Posture
* **Location**: [Line 18](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L18), [Lines 10334–10340](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L10334-L10340), [Lines 10568–10585](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L10568-L10585)
* **Mechanics**:
  1. `sslvpn-web-mode enable` is enabled in `system global` and inside portal `full-access`.
  2. Factory default self-signed certificate `Fortinet_Factory` is in use.
  3. The authorized user group `SSL-VPN-GROUP` contains local accounts including `guest`, `test`, `test1`, `radius`, `Scorg`, `HIS`, `sachin`.
  4. **No Two-Factor Authentication (2FA)** is enforced for SSL-VPN users.
* **Impact**:
  1. Compromise of any test or guest account password grants full remote tunnel access to the entire hospital internal subnet (`192.168.0.0/23`) via Policy 11.
  2. FortiOS SSL-VPN Web Mode has historically been subject to critical zero-day vulnerabilities (e.g., CVE-2023-27997, CVE-2024-21762).
* **Remediation**:
  * Disable SSL-VPN Web Mode (`set sslvpn-web-mode disable`) and use Tunnel Mode only.
  * Delete `guest`, `test`, and `test1` accounts.
  * Enforce FortiToken 2FA or integrate with corporate SAML / Azure AD SSO for all remote VPN users.
  * Replace `Fortinet_Factory` with a valid commercial CA certificate.

---

### 🔴 Finding 4: Security Policies with Inverted Intent (Permitting Traffic)
* **Location**: [Policy 12 (Line 15380)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15380), [Policy 15 (Line 15187)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15187), [Policy 20 (Line 15226)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15226)
* **Mechanics**:
  ```fortios
  config firewall policy
      edit 12
          set name "BLOCK GEOGRAPHIC TRAFFIC"
          set srcintf "virtual-wan-link"
          set dstintf "internal2"
          set srcaddr "BLOCKED COUNTRIES"
          set dstaddr "internal2 address"
          set action accept   # <-- Should be DENY!
          set logtraffic all
      next
      edit 15
          set name "Internet_Blocked"
          set srcintf "internal2"
          set dstintf "virtual-wan-link"
          set srcaddr "internet_block_user"
          set dstaddr "all"
          set action accept   # <-- Should be DENY!
          set logtraffic disable
      next
  ```
* **Impact**:
  1. Inbound traffic originating from countries in `BLOCKED COUNTRIES` is **explicitly permitted** into the internal network.
  2. Users in `internet_block_user` are granted full internet access rather than being blocked.
* **Remediation**:
  * Change the action of Policies 12, 15, and 20 from `accept` to **`deny`**.

---

### 🔴 Finding 5: Critical Outbound and Inbound Traffic Unlogged
* **Location**: [Policy 29 (Line 15334)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15334), [Policy 16 (Line 15237)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15237), [Policy 26 (Line 15430)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15430)
* **Mechanics**:
  ```fortios
  config firewall policy
      edit 29
          set name "Lan to Wan_General Policy"
          set srcintf "internal2"
          set dstintf "virtual-wan-link"
          set action accept
          set srcaddr "all"
          set dstaddr "all"
          set service "ALL"
          # logtraffic is default/disabled
      next
  ```
* **Impact**:
  Outbound user traffic leaving the hospital LAN and incoming traffic to internal server `192.168.0.50` generate zero logs. Threat actors can exfiltrate data or move laterally completely undetected.
* **Remediation**:
  * Set `set logtraffic all` on Policies 29, 16, 26, 8, and 9.

---

### 🟠 Finding 6: 8-Hour Administrative Session Timeout
* **Location**: [Line 7](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L7)
* **Mechanics**:
  ```fortios
  config system global
      set admintimeout 480
  end
  ```
* **Impact**:
  Administrative GUI sessions remain active for 480 minutes (8 hours) without re-authentication, leaving management sessions vulnerable to physical or remote session hijacking.
* **Remediation**:
  * Reduce `admintimeout` to `15` minutes (`set admintimeout 15`).

---

### 🟠 Finding 7: Cleartext HRMS Web Application Published to WAN
* **Location**: [Policy 25 (Line 15441)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15441) on [VIP `HRM SENSYS` (Line 14380)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L14380)
* **Mechanics**:
  Permits external traffic from `all` on WAN interface to public IP `60.254.15.149` port 80, which is forwarded to internal HRMS server `192.168.1.245`:
  ```fortios
  config firewall policy
      edit 25
          set name "HRM _SENSYS_PORT_80"
          set srcintf "virtual-wan-link"
          set dstintf "internal2"
          set action accept
          set srcaddr "all"
          set dstaddr "HRM SENSYS"
          set service "ALL"
      next
  ```
* **Impact**:
  Employee credentials, payroll records, and sensitive personal health information (PHI/PII) transmitted over cleartext HTTP can be intercepted on the public network via man-in-the-middle attacks.
* **Remediation**:
  * Enforce HTTPS (port 443) with SSL offloading or redirect, and restrict access via SSL-VPN or IP whitelisting.

---

### 🟠 Finding 8: Development / Test Web Server Exposed on WAN
* **Location**: [Policy 8 (Line 15288)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15288) on [VIP `TEST SERVER` (Line 14240)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L14240)
* **Mechanics**:
  Inbound HTTP (Port 80) traffic to test server `192.168.0.6` is permitted from `all` external IPs with **logging disabled**.
* **Impact**:
  Test and development environments typically run unhardened code, debug endpoints, and default credentials, serving as an easy entry point for network lateral movement.
* **Remediation**:
  * Decommission the test VIP or restrict access to internal VPN users only.

---

### 🟠 Finding 9: Inbound Internal App Server Port 8080 Unlogged
* **Location**: [Policy 16 (Line 15237)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15237)
* **Mechanics**:
  Permits inbound traffic on port 8080 to internal host `192.168.0.50` with `set logtraffic disable` and no UTM profiles.
* **Impact**:
  Any remote exploitation or probing against internal host `192.168.0.50` produces zero audit trail.
* **Remediation**:
  * Attach IPS sensor, restrict source IP addresses, and enable `logtraffic all`.

---

## 4. Medium & Hygiene Findings

| Finding | Details | Remediation |
| :--- | :--- | :--- |
| **Secondary Admin Account Lacks 2FA** | Account `admin1` ([Line 216](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L216)) has `super_admin_readonly` profile but **no 2FA** is bound. | Assign a FortiToken or email 2FA to `admin1`. |
| **Dead / Inactive Policies** | Policies 6, 21, and 24 ([Lines 15198, 15212, 15362](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/BETHANY-60F_7-4_2795_202610051327.conf#L15198)) are disabled and retain obsolete rules. | Prune disabled legacy policies to maintain a clean configuration base. |
| **Inconsistent SSL/SSH Profiles** | Policies 17 and 22 use `Clone of no-inspection`, bypassing SSL certificate inspection. | Standardize all web-browsing rules to use `certificate-inspection` or `deep-inspection`. |
| **Missing Centralized Log Forwarding** | No FortiAnalyzer or remote Syslog destination is configured. Logs stored in local RAM will be overwritten quickly. | Configure `config log syslogd setting` or `config log fortianalyzer setting`. |
| **Missing High Availability (HA)** | Device operates as a standalone unit. Any hardware or power failure causes a total hospital network outage. | Deploy a secondary FortiGate-60F unit in Active/Passive FGCP HA mode. |

---

## 5. Summary Policy Rule Analysis Matrix

| # | Rule Name | From $\rightarrow$ To | Action | Service | Source / Destination | Log Setting | Profiles Attached | Status |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `Allow_Application_URL` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `MAIN`, `ANNEX` $\rightarrow$ App URLs | `all` | AV, WebFilter | Active / 🟠 No IPS |
| 2 | `IHX_PORT_88_POLICY` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `IHX_88` (192.168.1.240:88) | `all` | **None** | Active / 🟠 Port 88 Open |
| 3 | `New_portforword` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ VIP Destination | `all` | **None** | Active / 🟠 Inbound DNAT |
| 4 | `MobileApp` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `MobileApp` (192.168.1.245:80) | `all` | **None** | Active / 🔴 Cleartext HTTP |
| 5 | `sentinelone.com_ Allowed` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `all` $\rightarrow$ `sentinelone.net` | `all` | **None** (No-inspection) | Active / 🟢 Whitelisted EDR |
| 6 | `Internet_Blocked` | `internal2` $\rightarrow$ `virtual-wan-link` | **Allow\*** | `ALL` | `internet_block_user` $\rightarrow$ `all` | **Disabled** | **None** | 🔴 **Misconfigured (Accepts Traffic)** |
| 7 | `Allow_provider` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `internet_block_user` $\rightarrow$ Provider URLs | `all` | **None** | Disabled / Legacy Rule |
| 8 | `ALLOW HTTPS` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `MAIN`, `ANNEX` $\rightarrow$ `LOGIN API` | **Disabled** | **None** | Disabled / Legacy Rule |
| 9 | `YouTube_Blocked` | `internal2` $\rightarrow$ `virtual-wan-link` | **Allow\*** | `ALL` | `MAIN`, `ANNEX` $\rightarrow$ `www.youtube.com` | **Disabled** | **None** | 🔴 **Misconfigured (Accepts Traffic)** |
| 10 | `PORT_FWD` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `192.168.0.50` (Port 8080) | **Disabled** | **None** | 🔴 **Unlogged Inbound Port 8080** |
| 11 | `SSL_VPN` | `ssl.root` $\rightarrow$ `internal2` | Allow | `ALL` | `SSL-VPN-GROUP` $\rightarrow$ `all` | `all` | **None** | 🔴 **Unrestricted LAN Access (No MFA)** |
| 12 | `C2MD_POLICY` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `C2MD_8080` (Port 8080) | `all` | **None** | Active / 🟠 Inbound Port 8080 |
| 13 | `DNAT` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `VH` (Port 4489) | `all` | **None** | Active / 🟠 Custom Inbound Port |
| 14 | `TEST APP SERVER` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `TEST SERVER` (Port 80) | **Disabled** | **None** | 🔴 **Unlogged Test Web Server** |
| 15 | `AI_Allow_Policy` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `AI_Allow_user_GRP` $\rightarrow$ `all` | `all` | AV, WebFilter | Active / 🟠 No IPS |
| 16 | `AI_Block_Policy` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `AI_Block_user_GRP` $\rightarrow$ `all` | `all` | AV, WebFilter | Active / 🟠 No IPS |
| 17 | `Lan to Wan_General Policy` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `all` $\rightarrow$ `all` | **Disabled** | AV, WebFilter | 🔴 **Main LAN Traffic Unlogged** |
| 18 | `Camera_Access` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `Camera_IP` $\rightarrow$ `all` | **Disabled** | **None** | 🔴 **Unlogged CCTV Outbound** |
| 19 | `CEO FULL ACCESS POLICY` | `internal2` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `CEO` $\rightarrow$ `all` | `all` | AV, WebFilter | Disabled / Legacy Rule |
| 20 | `BLOCK GEOGRAPHIC TRAFFIC` | `virtual-wan-link` $\rightarrow$ `internal2` | **Allow\*** | `ALL` | `BLOCKED COUNTRIES` $\rightarrow$ `internal2` | `all` | **None** | 🔴 **Misconfigured (Accepts Traffic)** |
| 21 | `S1 URL ALLOW LIST` | `any` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `all` $\rightarrow$ S1 URLs | `all` | **None** | Active / 🟢 Whitelisted EDR |
| 22 | `S1 Mngt to Syslog Server` | `any` $\rightarrow$ `virtual-wan-link` | Allow | `ALL` | `all` $\rightarrow$ S1 Syslog | `all` | **None** | Active / 🟢 EDR Logging |
| 23 | `LAN_To_LAN_Hairpin` | `internal2` $\rightarrow$ `internal2` | Allow | `ALL` | `internal2 address` $\rightarrow$ VIP Hosts | `all` | **None** | Active / 🟢 Hairpin NAT |
| 24 | `RADIUS PORT FOWARD` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `RADIUS4_...` (Port 1812) | **Disabled** | **None** | 🔴 **Unlogged RADIUS Exposure** |
| 25 | `HRM _SENSYS_PORT_80` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `ALL` | `all` $\rightarrow$ `HRM SENSYS` (Port 80) | `all` | **None** | 🔴 **Cleartext HRMS Exposure** |
| 26 | `Cathlab_Phillips_VIP_TCP` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `SSH`, `HTTPS` | `all` $\rightarrow$ `Cathlab_Phillips_TCP` | `all` | **None** | 🔴 **Medical System Exposed to WAN** |
| 27 | `Cathlab_Phillips_VIP_UDP` | `virtual-wan-link` $\rightarrow$ `internal2` | Allow | `IKE` | `all` $\rightarrow$ `Cathlab_Phillips_UDP` | `all` | **None** | 🟠 IPsec Port 4500 Open |

---

## 6. Prioritized Action Checklist

1. [ ] **Reduce Admin Timeout**: Lower `admintimeout` from 480 minutes to 15 minutes.
2. [ ] **Fix Inverted Policy Actions**: Set Action to **`deny`** on Policy 12 (`BLOCK GEOGRAPHIC TRAFFIC`), Policy 15 (`Internet_Blocked`), and Policy 20 (`YouTube_Blocked`).
3. [ ] **Restrict Inbound Medical & Auth Access**: Whitelist authorized external vendor/branch IPs on Policy 30 (Cathlab) and Policy 26 (RADIUS) instead of `all`.
4. [ ] **Enable Logging System-Wide**: Turn on `logtraffic all` for Policy 29 (General LAN), Policy 16, Policy 26, and Policy 8.
5. [ ] **Harden Remote SSL-VPN**:
   - [ ] Disable SSL-VPN Web Mode (`set sslvpn-web-mode disable`).
   - [ ] Delete unused/test accounts (`guest`, `test`, `test1`).
   - [ ] Enforce Multi-Factor Authentication (FortiToken / SAML SSO) for all remaining SSL-VPN users.
   - [ ] Replace `Fortinet_Factory` certificate with a signed CA certificate.
6. [ ] **Apply IPS and Application Control**: Attach `ips-sensor` and `application-list` to all inbound VIP policies and outbound LAN traffic rules.
7. [ ] **Configure Remote Syslog / FortiAnalyzer**: Export firewall and security events to an external SIEM/Syslog server.
8. [ ] **Prune Disabled Rules**: Remove legacy disabled rules (Policies 6, 21, 24).

---

## 7. FortiOS CLI Remediation Scripts

### Phase 1: Immediate Emergency Hardening (Apply Today)

```fortios
# 1. Reduce admin timeout to 15 minutes and disable SSL-VPN web mode
config system global
    set admintimeout 15
    set sslvpn-web-mode disable
end

# 2. Fix inverted policy actions (Correct Deny rules)
config firewall policy
    edit 12
        set action deny
        set logtraffic all
    next
    edit 15
        set action deny
        set logtraffic all
    next
    edit 20
        set action deny
        set logtraffic all
    next
end

# 3. Enable full traffic logging on critical unlogged rules
config firewall policy
    edit 29
        set logtraffic all
    next
    edit 16
        set logtraffic all
    next
    edit 26
        set logtraffic all
    next
    edit 8
        set logtraffic all
    next
    edit 9
        set logtraffic all
    next
end

# 4. Remove insecure test/guest accounts from SSL-VPN
config user group
    edit "SSL-VPN-GROUP"
        set member "sachin" "HIS" "Scorg"
    next
end
config user local
    delete "guest"
    delete "test"
    delete "test1"
end
```

---

### Phase 2: Inbound Perimeter Defense & IPS Activation (Within 48 Hours)

```fortios
# 1. Create trusted address objects for authorized remote partners
config firewall address
    edit "Philips_Support_IPs"
        set subnet <Authorized_Vendor_Public_IP> 255.255.255.255
    next
    edit "Authorized_RADIUS_Clients"
        set subnet <Authorized_Branch_Public_IP> 255.255.255.255
    next
end

# 2. Restrict inbound policies to authorized source IP objects only
config firewall policy
    edit 30
        set srcaddr "Philips_Support_IPs"
        set utm-status enable
        set ips-sensor "default"
        set application-list "default"
    next
    edit 26
        set srcaddr "Authorized_RADIUS_Clients"
        set utm-status enable
        set ips-sensor "default"
    next
    edit 25
        set utm-status enable
        set ips-sensor "default"
        set application-list "default"
        set ssl-ssh-profile "certificate-inspection"
    next
    edit 18
        set utm-status enable
        set ips-sensor "default"
        set application-list "default"
    next
    edit 29
        set ips-sensor "default"
        set application-list "default"
    next
end
```

---

### Phase 3: Central Logging & Certificate Hardening (Within 1 Week)

```fortios
# 1. Configure central syslog export
config log syslogd setting
    set status enable
    set server "<SIEM_Syslog_IP>"
    set mode udp
    set port 514
    set facility local7
end

# 2. Bind 2FA FortiToken to secondary administrator
config system admin
    edit "admin1"
        set two-factor fortitoken
        set fortitoken "<FortiToken_Serial>"
    next
end
```
