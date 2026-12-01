# Day 05: Firewalls, VPNs, Proxies and NAT

**Challenge:** 90-Day SOC Analyst Journey  
**Topic:** Network Security Infrastructure  
**Status:** Learning record drafted; practical validation pending.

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
