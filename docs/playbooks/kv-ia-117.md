# [KV-IA-117] Perimeter IPS Critical Exploit Hit With Outbound Follow-On

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Perimeter IPS Critical Exploit Hit With Outbound Follow-On. The rule analyzes CommonSecurityLog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Common Event Format (CEF)
- **Tables:** `CommonSecurityLog`
- **Entity mappings:** IP:Address -> `SourceIP`, IP:Address -> `DestinationIP`

## Detection Query (KQL)
```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where ThreatSeverity >= 7 or DeviceEventCategory has_any ("intrusion", "exploit", "ips", "vulnerability")
| where DeviceAction !in~ ("allow", "allowed", "accept")
| project TimeGenerated, DeviceVendor, DeviceProduct, DeviceName, SourceIP, DestinationIP, DeviceEventClassID, Activity, DeviceAction, ThreatSeverity, Message
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tune known scanner signatures only after validating the excluded source addresses and signature IDs.

## Analyst Triage Steps
1. Review the perimeter ips critical exploit hit with outbound follow-on network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for perimeter ips critical exploit hit with outbound follow-on.
