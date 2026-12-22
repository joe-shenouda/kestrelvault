# [KV-IA-117] Perimeter IPS Critical Exploit Hit With Outbound Follow-On

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Perimeter IPS Critical Exploit Hit With Outbound Follow-On using CommonSecurityLog (MITRE ATT&CK T1190), correlating IP (SourceIP); IP (DestinationIP).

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
1. Inspect the triggering CommonSecurityLog record(s) and pivot on SourceIP, DestinationIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting CommonSecurityLog evidence for incident response, and add vetted exclusions only after owner sign-off.
