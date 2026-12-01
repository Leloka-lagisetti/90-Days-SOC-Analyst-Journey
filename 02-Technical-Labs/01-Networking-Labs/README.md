
# IP Address Analysis

## Objective

Understand IPv4 network configuration, identify private and public IP addresses, and perform basic subnet calculations using Windows networking tools.

## 1. Practical Lab: Inspect Local Network Configuration

### Command used

```powershell
ipconfig /all
```

### Environment

- Operating System: Windows
- Network Adapter: Killer(R) Wi-Fi 6 AX1650w
- Connection: Wi-Fi

### Observed network configuration

| Parameter | Observed Value |
|---|---|
| IPv4 Address | `192.168.68.104` |
| Subnet Mask | `255.255.255.0` |
| CIDR Prefix | `/24` |
| Default Gateway | `192.168.68.1` |
| DHCP Enabled | Yes |
| DNS Servers | `106.51.40.181`, `202.83.30.162` and IPv6 DNS entries |

*Note: The MAC address and other unnecessary device-identifying information are intentionally excluded.*

### Analysis

- The IPv4 address belongs to the private `192.168.0.0/16` address range.
- The subnet mask `255.255.255.0` represents a `/24` network.
- The default gateway is the router used to reach external networks.
- DHCP automatically assigns network configuration.
- DNS servers resolve domain names into IP addresses.

## 2. Subnet Calculation: /24

Given:

```text
IP Address: 192.168.68.104
Subnet Mask: 255.255.255.0
CIDR: /24
```

Results:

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

```text
IP Address: 192.168.10.70
Subnet Mask: 255.255.255.192
CIDR: /26
```

Calculation:

```text
Block Size = 256 - 192
           = 64
```

The address belongs to the subnet covering `.64` through `.127`.

Results:

| Parameter | Result |
|---|---|
| Network Address | `192.168.10.64` |
| Broadcast Address | `192.168.10.127` |
| First Usable Address | `192.168.10.65` |
| Last Usable Address | `192.168.10.126` |
| Total Addresses | 64 |
| Usable Host Addresses | 62 |

## 4. Private IPv4 Address Ranges

The three RFC 1918 private IPv4 ranges are:

| Class | Private Address Range |
|---|---|
| 10/8 | `10.0.0.0/8` |
| 172.16/12 | `172.16.0.0/12` |
| 192.168/16 | `192.168.0.0/16` |

Memory trick:

**10, 172 (16–31), 192.168**

Examples:

| IP Address | Classification |
|---|---|
| `10.10.5.20` | Private |
| `172.20.10.5` | Private |
| `192.168.1.100` | Private |
| `8.8.8.8` | Public |
| `172.32.1.10` | Public |
| `192.169.1.10` | Public |

Note: Addresses outside the private ranges are not necessarily globally routable public addresses. IPv4 also contains reserved and special-purpose ranges.

## 5. SOC Analyst Relevance

Understanding IP addressing and subnetting helps SOC analysts:

- Identify internal and external network communication.
- Recognize private IP addresses in security logs.
- Investigate suspicious source and destination IP addresses.
- Understand network boundaries and segmentation.
- Interpret firewall and SIEM alerts.
- Identify unusual communication between network segments.

## 6. Evidence

Practical evidence captured:

- `ipconfig /all` output showing Windows network configuration.

Add the screenshot to this folder:

```text
IP-Address-Analysis/
├── README.md
└── Evidence/
    └── 01-ipconfig-network-configuration.png
```

## 7. Lab Status

**Status:** Practical configuration inspection and subnetting exercises completed.

Skills practised:
- IPv4 configuration analysis
- Private and public IP identification
- CIDR notation
- Subnet and broadcast calculations
- Network gateway and DNS identification
- Windows PowerShell networking commands

**Environment:** Personal Windows computer.

**Security note:** This exercise involved inspecting the local network configuration. No unauthorized scanning or network activity was performed.
