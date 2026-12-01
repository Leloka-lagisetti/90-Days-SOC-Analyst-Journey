# IP Address Analysis

## Objective

Understand IPv4 network configuration, identify private IP addresses and perform subnet calculations using Windows networking tools.

## 1. Practical Network Configuration

Command:

```powershell
ipconfig /all
```

Environment:
- Operating System: Windows
- Network Adapter: Killer(R) Wi-Fi 6 AX1650w
- Connection: Wi-Fi

Observed configuration:

| Parameter | Observed Value |
|---|---|
| IPv4 Address | `192.168.68.104` |
| Subnet Mask | `255.255.255.0` |
| CIDR Prefix | `/24` |
| Default Gateway | `192.168.68.1` |
| DHCP Enabled | Yes |
| DNS Servers | `106.51.40.181`, `202.83.30.162` and IPv6 DNS entries |

The MAC address and other unnecessary device-identifying information are intentionally excluded.

## 2. Subnet Calculation: /24

Given:
- IP Address: `192.168.68.104`
- Subnet Mask: `255.255.255.0`
- CIDR: `/24`

| Parameter | Result |
|---|---|
| Network Address | `192.168.68.0` |
| Broadcast Address | `192.168.68.255` |
| First Usable Address | `192.168.68.1` |
| Last Usable Address | `192.168.68.254` |
| Total Addresses | 256 |
| Usable Host Addresses | 254 |

## 3. Subnet Calculation: /26

Given:
- IP Address: `192.168.10.70`
- Subnet Mask: `255.255.255.192`
- CIDR: `/26`

Block size = 256 - 192 = 64. The address belongs to the subnet covering `.64` through `.127`.

| Parameter | Result |
|---|---|
| Network Address | `192.168.10.64` |
| Broadcast Address | `192.168.10.127` |
| First Usable Address | `192.168.10.65` |
| Last Usable Address | `192.168.10.126` |
| Total Addresses | 64 |
| Usable Host Addresses | 62 |

## 4. Private IPv4 Address Ranges

The RFC 1918 private IPv4 ranges are:

| Range | CIDR |
|---|---|
| 10/8 | `10.0.0.0/8` |
| 172.16/12 | `172.16.0.0/12` |
| 192.168/16 | `192.168.0.0/16` |

Examples:
- `10.10.5.20`: Private
- `172.20.10.5`: Private
- `192.168.1.100`: Private
- `8.8.8.8`: Public
- `172.32.1.10`: Outside the RFC 1918 private ranges
- `192.169.1.10`: Outside the RFC 1918 private ranges

Addresses outside the private ranges are not necessarily globally routable public addresses; IPv4 also has reserved and special-purpose ranges.

## 5. SOC Analyst Relevance

Understanding IP addressing and subnetting helps SOC analysts:
- Identify internal and external network communication.
- Recognize private IP addresses in security logs.
- Investigate suspicious source and destination IP addresses.
- Understand network boundaries and segmentation.
- Interpret firewall and SIEM alerts.

## 6. Evidence

Practical evidence: `ipconfig /all` output showing Windows network configuration.

Screenshot: [01-ipconfig-network-configuration.png](./Evidence/01-ipconfig-network-configuration.png)

## 7. Lab Status

**Status:** Practical configuration inspection and subnetting exercises completed.

Skills practised: IPv4 configuration analysis, private IP identification, CIDR notation, subnet calculations, and gateway/DNS identification.

**Environment:** Personal Windows computer.

**Security note:** This exercise involved inspecting local network configuration. No unauthorized scanning or network activity was performed.
