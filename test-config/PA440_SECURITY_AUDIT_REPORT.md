# Palo Alto Networks PA-440 Security Audit & Compliance Report

**Target Configuration**: [`PA440_Config_07_10_2026.xml`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml)  
**Device**: Palo Alto Networks PA-440 (`Techsec_FW`)  
**PAN-OS Version**: `11.1.0` (detail-version `11.1.10`)  
**Audit Date**: October 2026  
**Total Rules Analyzed**: 18 Security Rules, 6 NAT Rules, 50 Address Objects  

---

## Executive Summary

An in-depth configuration and security posture audit was conducted on the Palo Alto Networks PA-440 firewall (`Techsec_FW`). The audit identified multiple critical vulnerabilities that compromise both the administrative management plane and perimeter security defenses.

```mermaid
pie title Security Findings by Severity
    "Critical" : 4
    "High Risk" : 5
    "Medium Risk" : 3
    "Hygiene / Low" : 1
```

> [!CAUTION]
> **Most Urgent Risks**:
> 1. **Public Management Exposure**: Cleartext HTTP and HTTPS web management are exposed to the public Internet on `ethernet1/7` (`59.152.52.18`) with **zero IP access restrictions**.
> 2. **Unauthenticated GlobalProtect VPN**: Remote access VPN utilizes a local database with **Multi-Factor Authentication (MFA) disabled**.
> 3. **Unprotected Inbound Web Services**: Public-facing DNAT traffic to internal servers (`MISP`/`WAZUH` and `ToolBoard`) is permitted with **no security profiles (AV/IPS/WildFire)** and **no logging**.
> 4. **Completely Shadowed Rule**: Security Rule 7 (`SOC-WAN-For Kali`) is completely shadowed by Rule 6, rendering its URL filtering policy non-functional.

---

## 1. Device Profile & System Configuration

| Parameter | Detected Value | Audit Assessment |
| :--- | :--- | :--- |
| **Hostname** | `Techsec_FW` | Standard identifier |
| **Model** | Palo Alto PA-440 | PAN-OS `11.1.10` |
| **Timezone** | `Asia/Calcutta` | Correct regional setting |
| **High Availability (HA)** | **Disabled** | Single Point of Failure (SPOF) |
| **NTP Servers** | **None** | 🔴 **Critical Missing Control** (Clock drift risk) |
| **DNS Resolvers** | `8.8.8.8` / `4.2.2.2` | Public resolvers utilized instead of enterprise DNS |
| **Panorama Management** | **None** | Standalone deployment |
| **Password Complexity** | **Disabled** | No password complexity profile enforced |
| **Local Password Hashing** | `$5$` (SHA-256 crypt) | Legacy hash type; `$6$` (SHA-512) recommended |

---

## 2. Network Topology & Zone Architecture

```mermaid
graph TD
    WAN["untrust (ethernet1/7 - 59.152.52.18/29)"]
    LAN["trust (ethernet1/4 - Techsec LAN)"]
    SOC["SOC (ethernet1/3.100, vlan.100)"]
    MGMT["TS-MGMT (ethernet1/3.101, vlan.101)"]
    VPN["VPN-ZONE (tunnel.1)"]
    PCPL["PCPL_Tunnel (tunnel.3)"]

    FW(("PA-440 Firewall"))
    WAN --- FW
    LAN --- FW
    SOC --- FW
    MGMT --- FW
    VPN --- FW
    PCPL --- FW
```

### Security Zone Overview

| Zone | Assigned Interfaces | Zone Protection Profile | Risk Level |
| :--- | :--- | :--- | :--- |
| `untrust` | `ethernet1/7` | **None** | 🔴 High (Vulnerable to floods/scans) |
| `trust` | `ethernet1/4` | **None** | 🟠 Medium (No internal flood control) |
| `SOC` | `ethernet1/3.100`, `vlan.100` | **None** | 🟠 Medium |
| `TS-MGMT` | `ethernet1/3.101`, `vlan.101` | **None** | 🟠 Medium |
| `VPN-ZONE` | `tunnel.1` | **None** | 🟠 Medium |
| `PCPL_Tunnel` | `tunnel.3` | **None** | 🟠 Medium |

---

## 3. Critical & High Security Findings

### 🔴 Finding 1: Administrative Web Management & HTTP Exposed to Public WAN
* **Location**: [`Blazznet-WAN` Profile](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L198-L208) on [Interface `ethernet1/7`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L253-L264)
* **Mechanics**:
  The interface management profile `Blazznet-WAN` is bound to WAN interface `ethernet1/7` (`59.152.52.18/29`):
  ```xml
  <entry name="Blazznet-WAN">
    <http>yes</http>
    <https>yes</https>
    <ping>yes</ping>
    <snmp>yes</snmp>
  </entry>
  ```
  `<permitted-ip>` is **empty**.
* **Impact**:
  1. Anyone on the Internet can access the PAN-OS administrative web interface via cleartext HTTP (port 80) and HTTPS (port 443).
  2. Cleartext HTTP allows credentials and session cookies to be intercepted in transit.
  3. SNMP is exposed to external probing.
* **Remediation**:
  * Immediately remove `Blazznet-WAN` from `ethernet1/7`, or remove `http`, `https`, and `snmp` from `Blazznet-WAN`.
  * Restrict all management traffic strictly to dedicated internal out-of-band management interfaces.

---

### 🔴 Finding 2: GlobalProtect Remote Access VPN Lacks MFA
* **Location**: [Authentication Profile `VPN-AUTH`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L159-L182)
* **Mechanics**:
  ```xml
  <entry name="VPN-AUTH">
    <method>
      <local-database />
    </method>
    <multi-factor-auth>
      <mfa-enable>no</mfa-enable>
    </multi-factor-auth>
  ```
* **Impact**:
  GlobalProtect Portal & Gateway are published to the public Internet ([Rule 16: `GP-Portal-WAN`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L3301)). Authentication relies exclusively on single-factor static passwords stored in the local database. If any user password is leaked or brute-forced, attackers gain direct network access to the internal network.
* **Remediation**:
  * Integrate GlobalProtect with an Enterprise Identity Provider (Azure AD / Okta / Duo / RADIUS) and enforce mandatory Multi-Factor Authentication (MFA).

---

### 🔴 Finding 3: Inbound Public Services to Internal Servers Lack Security Profiles & Logging
* **Location**: [Security Rule: `Internet to MISP and ToolBoard`](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L3112-L3134)
* **Mechanics**:
  Permits external traffic from `untrust any` to public IPs `59.152.52.19` and `59.152.52.20` on ports `8000`, HTTP, and HTTPS, which are DNATed to internal hosts `WAZUH` and `ToolBoard_192.168.9.209`:
  ```xml
  <entry name="Internet to MISP and ToolBoard">
    <from><member>untrust</member></from>
    <to><member>trust</member></to>
    <source><member>any</member></source>
    <destination>
      <member>59.152.52.19</member>
      <member>59.152.52.20</member>
    </destination>
    <action>allow</action>
    <!-- No profile-setting -->
    <!-- No log-setting -->
  </entry>
  ```
* **Impact**:
  External traffic reaches internal hosts without being scanned for exploits, vulnerabilities, web attacks, or malware by Antivirus, Vulnerability Protection, or WildFire. Furthermore, sessions are **not forwarded to syslog or Wazuh SIEM**, creating a complete visibility blind spot.
* **Remediation**:
  * Attach a strict Security Profile Group (Antivirus, Vulnerability Protection with blocking on critical/high, Anti-Spyware, and WildFire).
  * Configure `<log-setting>` to forward traffic logs to `Wazuh_Syslog` / `toSyslog`.

---

### 🔴 Finding 4: Rule 7 (`SOC-WAN-For Kali`) is Completely Shadowed by Rule 6
* **Location**: [Rule 6 (`SOC-WAN`)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L3184) & [Rule 7 (`SOC-WAN-For Kali`)](file:///c:/Users/utkar/OneDrive/Desktop/New%20folder/batfish/test-config/PA440_Config_07_10_2026.xml#L3200)
* **Mechanics**:
  Both rules have identical matching criteria:
  * From: `SOC`
  * To: `untrust`
  * Source: `SOC-LAN`
  * Destination: `any`
  * Application: `any`
  * Service: `application-default`
  
  Rule 6 appears first in the rulebase. Rule 7 has a URL filtering profile (`Kali-Allow`), whereas Rule 6 does not.
* **Impact**:
  Because Rule 6 catches 100% of the traffic, Rule 7 is **never matched**. The `Kali-Allow` URL Filtering profile is **completely dead code**.
* **Remediation**:
  * Either narrow Rule 7's source IP to Kali specifically (`192.168.8.55`) and place it **above** Rule 6, or consolidate them.

---

### 🟠 Finding 5: Next-Generation Firewall Operating in Legacy Port-Based Mode
* **Severity**: 🟠 **HIGH**
* **Finding**: 15 out of 16 allow rules specify `application any`.
* **Impact**:
  App-ID (the core next-generation capability of PAN-OS) is almost entirely bypassed. Any application running over allowed ports (such as non-standard tunnels or proxy tools running over TCP 80/443) will bypass intended restrictions.
* **Remediation**:
  * Transition rules from `application any` to specific App-IDs (e.g., `ssl`, `web-browsing`, `dns`, `git`) using the PAN-OS Policy Optimizer.

---

### 🟠 Finding 6: Complete Absence of SSL/TLS Decryption
* **Severity**: 🟠 **HIGH**
* **Finding**: `0` Decryption rules are configured.
* **Impact**:
  Over 90% of modern web traffic is TLS encrypted. Without SSL Forward Proxy decryption, threat inspection profiles (Antivirus, Vulnerability Protection, File Blocking, Data Filtering) are blind to encrypted payloads.
* **Remediation**:
  * Deploy SSL Forward Proxy decryption for outbound web traffic, starting with high-risk categories.

---

### 🟠 Finding 7: Zero Zone Protection Profiles Configured
* **Severity**: 🟠 **HIGH**
* **Finding**: All 8 security zones have `zone_protection_profile: None`.
* **Impact**:
  The firewall perimeter has no defenses against SYN floods, UDP/ICMP floods, port scans, host sweeps, or malformed/spoofed IP packets.
* **Remediation**:
  * Create and apply a Zone Protection Profile to all zones (especially `untrust`) enabling SYN cookies, ICMP flood limits, and packet drop on invalid flags.

---

### 🟠 Finding 8: Default Interzone Drop Rule Unlogged (Blind Spots)
* **Severity**: 🟠 **HIGH**
* **Finding**: Factory default `interzone-default` rule is not overridden.
* **Impact**:
  In PAN-OS, unmatched interzone traffic is silently discarded without generating log entries by default. Unauthorized scanning or probing against the firewall perimeter produces no telemetry for the SIEM.
* **Remediation**:
  * Override `interzone-default` to enable `<log-end>yes</log-end>` with log forwarding to `Wazuh_Syslog`.

---

### 🟠 Finding 9: Missing NTP Configuration
* **Severity**: 🟠 **HIGH**
* **Finding**: No primary or secondary NTP server is defined in `<deviceconfig>/<system>`.
* **Impact**:
  Clock drift will invalidate TLS certificate validation, desynchronize GlobalProtect authentication, and corrupt forensic timelines in Wazuh SIEM.
* **Remediation**:
  * Configure redundant NTP servers (e.g., `time.google.com` or internal enterprise NTP).

---

## 4. Medium & Hygiene Findings

| Finding | Details | Remediation |
| :--- | :--- | :--- |
| **58% Dead Address Objects** | 29 out of 50 address objects are never referenced in any rule, group, or NAT policy (e.g., `AnyDesk`, `AWS_Kibana`, `Sophos_IP`, `Syslog Server`). | Delete orphaned address objects to maintain clean policy management. |
| **Broad Port-Forwarding in NAT** | NAT rule `MISP` forwards `service: any` on public IP `59.152.52.20` to internal `WAZUH`. | Restrict NAT translation strictly to required service ports (e.g. 443). |
| **Legacy IKE/IPsec Default Proposals** | Profile `default` contains deprecated `group2`, `3des`, and `sha1`. | Ensure the `default` crypto profile is not utilized in any active tunnels. |

---

## 5. Summary Policy Rule Analysis Matrix

| # | Rule Name | From $\rightarrow$ To | Action | App / Service | Profiles Attached | Log Forwarding | Status |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `Allow_PC_Bypass` | `trust` $\rightarrow$ `untrust` | Allow | `any` / `any` | None | Wazuh_Syslog | Overly Permissive |
| 2 | `Internet to MISP and ToolBoard` | `untrust` $\rightarrow$ `trust` | Allow | `any` / 80, 443, 8000 | **None** | **None** | 🔴 **Critical Risk** |
| 3 | `Kali-Allow` | `SOC` $\rightarrow$ `untrust` | Allow | `any` / `any` | URL-Filtering | **None** | No Threat Profiles |
| 4 | `rule1` | `trust` $\rightarrow$ `untrust` | Allow | `any` / `any` | AV, Vuln, Spyware, URL | toSyslog | Any/Any Port Allow |
| 5 | `Techsec_TO_192.168.8.20-Printer` | `trust` $\rightarrow$ `SOC` | Allow | `any` / `any` | **None** | **None** | Unprotected Internal |
| 6 | `SOC-WAN` | `SOC` $\rightarrow$ `untrust` | Allow | `any` / app-default | AV, Vuln, File-Blocking | toSyslog | Broad Outbound |
| 7 | `SOC-WAN-For Kali` | `SOC` $\rightarrow$ `untrust` | Allow | `any` / app-default | AV, Vuln, File, URL | toSyslog | 🔴 **100% Shadowed** |
| 8 | `TS-MGMT_TO_ALL` | `TS-MGMT` $\rightarrow$ `untrust` | Allow | `any` / app-default | **None** | **None** | Unprotected Outbound |
| 9 | `SOC_TO_PCPL-192.168.0.252` | `SOC` $\rightarrow$ `PCPL_Tunnel` | Allow | `any` / app-default | **None** | **None** | Unprotected Tunnel |
| 10 | `TS-MGMT_TO_TECHSEC_LAN` | `TS-MGMT`,`trust` $\rightarrow$ Both | Allow | `any` / `any` | **None** | **None** | Unprotected Inter-VLAN |
| 11 | `SOC-to-TS_LAN` | `SOC` $\rightarrow$ `trust` | Allow | `any` / `any` | AV, Vuln, Spyware, URL | toSyslog | Broad Services |
| 12 | `TS_PCPL` | `trust`,`TS-MGMT` $\rightarrow$ `PCPL` | Allow | `any` / `any` | **None** | toSyslog | No Threat Profiles |
| 13 | `PCPL_TS` | `PCPL` $\rightarrow$ `trust`,`TS-MGMT` | Allow | `any` / `any` | **None** | toSyslog | No Threat Profiles |
| 14 | `VPN-Policy` | `VPN-ZONE` $\rightarrow$ `trust` | Allow | `any` / `any` | **None** | **None** | Unprotected VPN |
| 15 | `VPN-Policy-INTERNET` | `VPN-ZONE` $\rightarrow$ `untrust` | Allow | `any` / `any` | **None** | **None** | Unprotected Outbound |
| 16 | `GP-Portal-WAN` | `untrust` $\rightarrow$ `untrust` | Allow | `ssl`, `web-browsing` | Vulnerability (Strict) | **None** | Portal Published |

---

## 6. Prioritized Action Checklist

1. [ ] **Disable WAN HTTP/HTTPS Management**: Detach `Blazznet-WAN` profile from `ethernet1/7` immediately.
2. [ ] **Enforce MFA on GlobalProtect**: Enable MFA on `VPN-AUTH` and link to identity provider.
3. [ ] **Harden Inbound Rule 2**: Attach Antivirus, Vulnerability Protection, Anti-Spyware, and WildFire profiles to `Internet to MISP and ToolBoard` and enable Log Forwarding to Wazuh.
4. [ ] **Resolve Shadowed Rule 7**: Restrict Rule 7's source to Kali host (`192.168.8.55`) and move above Rule 6.
5. [ ] **Configure NTP**: Add redundant NTP servers in device settings.
6. [ ] **Enable Zone Protection**: Create and bind Zone Protection Profiles to `untrust` and `trust`.
7. [ ] **Log Interzone Default Drops**: Override `interzone-default` to log dropped traffic to SIEM.
8. [ ] **Prune Dead Objects**: Remove the 29 unused address objects from the configuration.
