# Day 05: Firewalls, VPNs, Proxies and NAT

**Challenge:** 90-Day SOC Analyst Journey  
**Topic:** Network Security Infrastructure  
**Status:** Practical checks completed; screenshot upload pending.

## 1. Learning Objectives

- Understand firewall functionality.
- Learn how VPNs protect network communication.
- Understand forward proxies.
- Understand Network Address Translation (NAT).
- Learn how these technologies affect SOC investigations.

## 2. Topics Covered

### Firewalls

Firewalls monitor and control network traffic based on security rules.

Common functions:

- Allow or block network traffic
- Filter inbound and outbound connections
- Apply network security policies
- Record permitted or blocked traffic when logging is configured

### VPN

A Virtual Private Network creates an encrypted communication tunnel between endpoints or networks.

SOC relevance:

- Investigating remote access
- Understanding encrypted traffic
- Identifying unusual VPN connections
- Reviewing VPN authentication events

### Proxy Servers

A proxy acts as an intermediary between a client and another destination.

SOC relevance:

- Monitoring web requests
- Reviewing destination domains
- Investigating unusual web activity
- Understanding proxy logs

### Network Address Translation

NAT translates IP addresses between network environments.

Common types:

- Static NAT
- Dynamic NAT
- Port Address Translation (PAT)

SOC relevance:

NAT can make it difficult to identify the original internal endpoint from an external connection unless translation logs are available.

## 3. Windows Investigation Commands

### Check Firewall Profiles

```powershell
Get-NetFirewallProfile
```

### Review Enabled Firewall Rules

```powershell
Get-NetFirewallRule -Enabled True
```

### Display Network Configuration

```powershell
ipconfig /all
```

### Display WinHTTP Proxy Configuration

```powershell
netsh winhttp show proxy
```

### Display Firewall Profiles

```powershell
netsh advfirewall show allprofiles
```

These commands are included as practical exercises to execute and document.

## 4. SOC Analyst Relevance

Understanding firewalls, VPNs, proxies, and NAT helps analysts:

- Investigate blocked and permitted connections.
- Understand remote access activity.
- Correlate proxy and firewall logs.
- Identify suspicious outbound communication.
- Trace internal systems behind NAT when suitable logs exist.

## 5. Practical Validation Checklist

- [ ] Review Windows firewall profiles.
- [ ] Inspect enabled firewall rules.
- [ ] Review local IP configuration.
- [ ] Check configured WinHTTP proxy settings.
- [ ] Understand the difference between VPN and proxy traffic.
- [ ] Document findings with sanitized screenshots.

## 6. Practical Results (2026-12-02)

The practical validation was completed and documented in [Firewall, VPN, Proxy and NAT Investigation](../../02-Technical-Labs/01-Networking-Labs/Firewall-VPN-Proxy-NAT/README.md).

Key observed results:

- Effective Windows Firewall policy: all profiles enabled; inbound default Block; outbound default Allow; allowed/blocked logging disabled in the inspected profile settings.
- Wi-Fi was classified as Public. Application-specific inbound rules were reviewed rather than assuming every allow rule represented an exposed service.
- Ten local persistent AnyDesk inbound allow rules were disabled after the user confirmed AnyDesk was no longer used. A firewall backup was exported and the disabled state was verified.
- TeamViewer service was running; its observed TCP listener was bound to loopback, and UDP endpoints were also present. External reachability was not established.
- Apache was not observed running, and no listener was found on TCP ports 80, 443, 8080 or 8443.
- VPN-related services/adapters were inspected. The observed IPv4 default route used Wi-Fi; no external VPN peer was demonstrated in the captured service-owned TCP connections.
- WinHTTP and current-user proxy settings showed direct access/no configured proxy in the inspected locations.
- VMware NAT Service and DHCP Service were running. VMware's VMnet8 configuration specified 192.168.35.2/24 on VMnet8, with the host adapter at 192.168.35.1. End-to-end guest NAT translation was not tested.

**Evidence note:** Practical screenshots were reviewed during the session. Upload sanitized screenshots to the lab Evidence folder before treating repository evidence collection as complete.

## 6. Key Takeaways

- Firewalls enforce network traffic policies.
- VPNs provide encrypted network connectivity.
- Proxies provide intermediary network communication.
- NAT translates network addresses.
- SOC analysts must understand these technologies when investigating network activity.

## 7. Learning Outcome

Develop an understanding of common network security infrastructure and how it affects endpoint and network investigations.

## 8. Next Step

Practise Windows security event log investigation and learn how authentication events can reveal suspicious login activity.
