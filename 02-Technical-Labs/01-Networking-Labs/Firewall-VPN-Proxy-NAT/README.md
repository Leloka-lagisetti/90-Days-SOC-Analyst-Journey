# Firewall, VPN, Proxy and NAT Investigation

**Investigation date:** 2026-12-02  
**Environment:** Personal Windows endpoint; Windows PowerShell ISE 5.1  
**Activity type:** Authorized local configuration and network-state review  
**Status:** Practical checks completed; seven evidence screenshots are present in the repository.

## 1. Objectives

- Review effective Windows Defender Firewall profiles and inbound allow rules.
- Distinguish firewall permissions from running processes, listening sockets and external reachability.
- Inspect TeamViewer and other selected application rules.
- Identify VPN adapters, services, routes and process-owned sockets.
- Review Windows proxy configuration.
- Identify the host and VMware VMnet8 NAT configuration.
- Record any local configuration change and verify its result.

## 2. Effective Windows Firewall policy

The initial profile query returned \`NotConfigured\` for default actions. The effective policy was then checked using:

\`\`\`powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
Select-Object Name, Enabled, DefaultInboundAction,
DefaultOutboundAction, LogBlocked, LogAllowed |
Format-Table -AutoSize
\`\`\`

Observed effective policy:

| Profile | Enabled | Default inbound | Default outbound | Log blocked | Log allowed |
|---|---|---|---|---|---|
| Domain | True | Block | Allow | False | False |
| Private | True | Block | Allow | False | False |
| Public | True | Block | Allow | False | False |

The active Wi-Fi network category was \`Public\`. Windows Firewall was enabled and inbound traffic was blocked by default on all three profiles. Firewall logging for allowed and blocked traffic was disabled in the inspected profile settings.

## 3. Inbound application-rule review

Enabled inbound allow rules were enumerated from the effective policy and selected application rules were expanded with application, port and address filters.

Notable Public-profile rules observed included:

| Application / rule | Observed rule scope | Follow-up |
|---|---|---|
| uTorrent Web | TCP and UDP; local port Any; remote address Any; edge traversal Block | Review whether the application is needed and running |
| AnyDesk | TCP and UDP rules for two executable paths; local port Any; remote address Any | Verify file, process and service presence |
| TeamViewer | Application and service rules for TCP and UDP; local port Any; remote address Any; edge traversal Block | Correlate service, sockets and signature |
| Apache HTTP Server | TCP and UDP; local port Any; remote address Any; edge traversal DeferToUser | Check service, process and listening ports |
| lolMiner | TCP and UDP rules for two versioned paths; local port Any; remote address Any | Verify whether the installation is expected |
| VPN Unlimited / OpenVPN / AnyConnect | Additional inbound rules were present; some applied to Any profile | Review executable and adapter/service context |

**Interpretation:** A firewall allow rule is a policy permission, not proof that the program is running, listening, receiving traffic or reachable from the internet. A wildcard port/address filter must be interpreted together with the application path, profile, protocol, edge-traversal policy, process state and actual network sockets.

## 4. AnyDesk stale-rule review and cleanup

The following checks were performed:

- The Downloads executable path referenced by the rules did not exist.
- The installed executable path referenced by the rules did not exist.
- No AnyDesk process was found in the process snapshot.
- No AnyDesk Windows service was found.
- No AnyDesk uninstall entry was returned from the inspected machine-wide and current-user uninstall registry locations.
- Ten enabled inbound allow rules were identified in the local persistent firewall store. They covered TCP and UDP rules for Public, Private and Domain profiles and referenced the two missing executable paths.

The user confirmed AnyDesk was no longer used. Before cleanup, a Windows Firewall policy backup was exported to the local Desktop as \`firewall-before-AnyDesk-cleanup.wfw\`. The 10 identified local persistent inbound allow rules were disabled, not deleted.

A post-change verification showed all 10 rules with \`Enabled = False\`. The backup file remains a local recovery artifact and is not included in this public repository.

**Assessment:** The evidence supports treating these as stale local firewall permissions associated with an application that the user no longer uses. This does not prove that no portable copy exists elsewhere on the endpoint.

## 5. TeamViewer service and socket investigation

The TeamViewer service was found running with Automatic startup. Its process was observed at the installed TeamViewer service executable path.

| Check | Observation |
|---|---|
| Service | TeamViewer |
| State / startup | Running / Automatic |
| TCP listener | \`127.0.0.1:5939\` |
| TCP connections | No established remote TCP peer was shown for the TeamViewer PID in the captured snapshot |
| UDP endpoints | Included wildcard IPv4 and IPv6 bindings, plus local interface-specific endpoints |
| Firewall | Enabled Public inbound TCP and UDP allow rules; edge traversal Block |
| Authenticode | Valid; signer identified as TeamViewer Germany GmbH |

The TCP listener was bound to loopback, not directly to the Wi-Fi address. UDP wildcard bindings indicate sockets bound on local interfaces; they do not by themselves prove that packets arrived or that the service was externally reachable.

**Assessment:** TeamViewer was running and had Public-profile inbound firewall permissions. The collected snapshot did not demonstrate an external TeamViewer session or external reachability.

## 6. Apache / Bitnami web-server check

A Public-profile inbound rule referenced the Bitnami WordPress Apache executable.

The following checks returned no matching Apache process, no matching Apache/Bitnami Windows service, and no listening TCP sockets on the inspected common web ports 80, 443, 8080 or 8443.

**Assessment:** The rule remained configured, but Apache was not observed running or listening on those checked ports at the time of collection. This is a point-in-time finding; it does not prove the software is uninstalled or that no other port is used.

## 7. VPN adapter, service and route review

Several VPN-related adapters were enumerated. The VPN Unlimited TAP and other TAP-Windows adapters inspected were disconnected. The Teredo pseudo-interface was reported as Not Present.

Services observed:

| Service | State | Startup | Process |
|---|---|---|---|
| OpenVPN Interactive Service | Running | Automatic | \`openvpnserv.exe\` |
| VPN Unlimited Service | Running | Automatic | \`vpn-unlimited-daemon.exe\` |
| VPN WireGuard Tunnel | Stopped | Manual | No running PID |

The VPN Unlimited daemon's TCP snapshot showed a local loopback listener and established loopback connections. No external TCP peer was identified for the inspected VPN Unlimited/OpenVPN service PIDs in that snapshot. No UDP endpoints owned by those two PIDs were returned by the query.

The IPv4 default route was:

| Destination | Next hop | Interface |
|---|---|---|
| \`0.0.0.0/0\` | Wi-Fi router | Wi-Fi |

The active default route used Wi-Fi rather than a VPN TAP adapter at the time of collection.

**Assessment and limitation:** The collected evidence did not demonstrate an active full-tunnel VPN route or an external VPN peer at that moment. This does not rule out split tunnelling, IPv6-specific routes, application-specific routing, or VPN activity handled by kernel drivers.

## 8. Proxy configuration review

Commands used:

\`\`\`powershell
netsh winhttp show proxy

$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Get-ChildItem Env:*proxy*
\`\`\`

Observed results:

- WinHTTP: Direct access (no proxy server).
- Current-user \`ProxyEnable\`: 0.
- Current-user \`ProxyServer\`: blank.
- Current-user \`AutoConfigURL\`: blank.
- Current-user \`AutoDetect\`: blank.
- No proxy-related environment variables were returned.

**Assessment:** No proxy was configured in the three inspected locations. Per-application, browser-specific or application-managed proxy settings were not exhaustively checked.

## 9. NAT and VMware VMnet8 investigation

The Windows \`Get-NetNat\` cmdlet failed with \`Invalid class\` / \`HRESULT 0x80041010\`, indicating that the queried Windows NAT CIM provider/class was unavailable in this environment. This does not establish that the computer or router has no NAT.

VMware's own NAT service and configuration were inspected separately.

| Component | Observation |
|---|---|
| VMware NAT Service | Running; Automatic startup |
| NAT process | \`vmnat.exe\`, path \`C:\Windows\SysWOW64\vmnat.exe\` |
| VMware DHCP Service | Running; Automatic startup |
| VMware VMnet8 host adapter | \`192.168.35.1\` |
| VMware NAT configuration file | \`%ProgramData%\VMware\vmnetnat.conf\` exists |
| VMnet8 NAT configuration | \`[host]\`, \`ip = 192.168.35.2/24\`, \`device = VMnet8\` |
| VMnet8 connected route | \`192.168.35.0/24\` |

The physical Wi-Fi interface had a private IPv4 address in \`192.168.68.0/24\` and used the Wi-Fi router as its IPv4 default gateway.

**Assessment:** VMware NAT is configured for VMnet8, its NAT service was running and its DHCP service was running. The host-side VMnet8 adapter was \`192.168.35.1\`, while the VMware NAT configuration specified \`192.168.35.2/24\` on VMnet8.

**Limitation:** No guest VM traffic or successful guest-to-internet address translation was captured in this exercise. The home router's NAT translation table was not inspected. The report therefore records VMware NAT configuration and service state, not an end-to-end NAT packet test.

## 10. SOC conclusions

1. Windows Firewall was enabled on Domain, Private and Public profiles, with effective inbound Block and outbound Allow defaults.
2. Multiple application-specific inbound allow rules existed. Their presence alone did not prove external exposure.
3. AnyDesk had 10 local persistent inbound allow rules referencing executable paths that were not present in the checks. Following user confirmation that AnyDesk was no longer used, the rules were disabled and the result was verified. A local firewall backup was exported.
4. TeamViewer was running, had Public-profile inbound allow rules, and had a loopback TCP listener plus UDP endpoints. No external session or reachability was established.
5. Apache was not observed running, and no listener was found on the four checked common web ports.
6. VPN-related services and adapters were present. The inspected TAP adapters were disconnected and the IPv4 default route used Wi-Fi. No external VPN peer was demonstrated in the captured service-owned TCP connections.
7. No proxy was configured in the inspected WinHTTP, current-user Internet Settings or environment-variable locations.
8. VMware NAT service/configuration for VMnet8 was present and active, but actual guest traffic translation was not tested.

No endpoint compromise or malicious activity is claimed by this lab. Findings are limited to the configurations, processes, sockets, routes and time windows inspected.

## 11. Skills practised

- Effective Windows Firewall policy inspection
- Application-specific inbound rule analysis
- Firewall rule scope and edge-traversal review
- Process, Windows service and socket correlation
- TCP listener and UDP endpoint interpretation
- VPN adapter and route inspection
- WinHTTP and current-user proxy configuration review
- VMware NAT service and configuration inspection
- Controlled firewall-rule cleanup with backup and verification
- Evidence-based reporting and statement of limitations

## 12. Evidence

Seven screenshots for the 2026-12-02 practical are present in the `Evidence/` folder:

- `01-Firewall-Effective-Policy.png`
- `02-AnyDesk-Cleanup.png`
- `03-TeamViewer-Investigation.png`
- `04-Apache-Service-Check.png`
- `05-VPN-Adapters-and-Routes.png`
- `06-Proxy-Configuration.png`
- `07-VMware-NAT-Investigation.png`

The files are verified as present in the GitHub repository. Review each image in GitHub to ensure no unnecessary account names, SIDs, MAC addresses or other host-specific identifiers are exposed before sharing the public portfolio link.
