# KestrelVault Detection Catalog

Total Rules: **510**

| ID | Name | Platform | Kind | Severity | Tactics | Playbook |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `KV-CA-001` | Session Token Replay Across Divergent ASNs | `sentinel` | `Scheduled` | High | CredentialAccess, InitialAccess | [Playbook](playbooks/kv-ca-001.md) |
| `KV-CA-002` | MFA Prompt Fatigue Burst Followed by Approval | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-002.md) |
| `KV-CA-003` | Session Token Reused From Unmanaged Device | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-003.md) |
| `KV-CA-004` | Primary Refresh Token Used From New Geography | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-004.md) |
| `KV-CA-005` | MFA Denied Repeatedly Before Approval From New IP | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-005.md) |
| `KV-CA-006` | Refresh Token Replay With Divergent OS Fingerprint | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-006.md) |
| `KV-CA-007` | User Reported MFA Fraud Followed by Token Activity | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-007.md) |
| `KV-CA-008` | Active Session Shifted Across Incompatible Browsers | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-008.md) |
| `KV-CA-009` | Delegated OAuth Token Consumed From Rare Country | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-009.md) |
| `KV-CA-010` | High-Volume Non-Interactive Token Refresh Across Apps | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-010.md) |
| `KV-CA-011` | Session Continuity From Compliant to Non-Compliant Host | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-011.md) |
| `KV-CA-012` | Authentication Downgraded From FIDO2 to SMS Factor | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-012.md) |
| `KV-CA-013` | Identical Token Identifier Active Across Multiple ISPs | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-013.md) |
| `KV-CA-014` | Teams Client Token Replayed Outside Corporate Network | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-014.md) |
| `KV-CA-015` | User Graph Token Replayed by Automated Script Client | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-015.md) |
| `KV-CA-016` | Off-Hours MFA Push Notification Burst Against Single User | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-016.md) |
| `KV-CA-017` | Token Claim Mismatch During Cross-Cloud Authentication | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-017.md) |
| `KV-CA-018` | Exchange Access Token Used With Rare User-Agent | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-018.md) |
| `KV-CA-019` | Token Replay Attempt Triggering Token Protection Failure | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-019.md) |
| `KV-CA-020` | Interactive Sign-In Followed by Token Replay Within 10 Minutes | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-020.md) |
| `KV-CA-021` | Admin Refresh Token Pivoted Across Multiple Cloud Clients | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-021.md) |
| `KV-CA-022` | SharePoint Session Cookie Reused From Anomalous ASN | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-022.md) |
| `KV-CA-023` | Repeated Voice Call MFA Rejections Prior to Success | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-023.md) |
| `KV-CA-024` | Azure Management Token Replayed From Non-Corporate IP | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-024.md) |
| `KV-CA-025` | Continued Token Usage After Session Revocation Event | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-025.md) |
| `KV-CA-026` | Distributed Password Spray Across Multiple Tenant Accounts | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-026.md) |
| `KV-CA-027` | Single External IP Spraying Invalid Passwords Across Users | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-027.md) |
| `KV-CA-028` | Password Spray Source Achieving Valid Credential Match | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-028.md) |
| `KV-CA-029` | High-Velocity Credential Stuffing Across Distinct Applications | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-029.md) |
| `KV-CA-030` | Service Principal Client Secret Brute-Force Attempts | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-030.md) |
| `KV-CA-031` | Password Spray Targeting Legacy Mail Protocols | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-031.md) |
| `KV-CA-032` | Tenant-Wide Surge in Smart Lockout Events | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-032.md) |
| `KV-CA-033` | Sustained Brute-Force Attempts Against Tier-0 Accounts | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-033.md) |
| `KV-CA-034` | Automated Password Spray via ROPC OAuth Endpoint | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-034.md) |
| `KV-CA-035` | Federated Identity Extranet Lockout Spray Pattern | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-035.md) |
| `KV-CA-036` | Low-and-Slow Password Spray Clustered by Hosting ASN | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-036.md) |
| `KV-CA-037` | Single Account Attacked Simultaneously From Rotating IPs | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-037.md) |
| `KV-CA-038` | High Ratio of Non-Existent Account Probing From External IP | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-038.md) |
| `KV-CA-039` | Valid Password Verified by Spraying IP Blocked Only at MFA | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-039.md) |
| `KV-CA-040` | Perimeter VPN Authentication Failures Across Distinct Users | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-040.md) |
| `KV-CA-041` | Repeated SMTP Submission Authentication Failures | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-041.md) |
| `KV-CA-042` | Remote Desktop Gateway Credential Spraying Activity | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-042.md) |
| `KV-CA-043` | Cloud Linux Fleet Distributed SSH Authentication Spray | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-043.md) |
| `KV-CA-044` | Repeated Failed Logins Against Privileged SQL Accounts | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-044.md) |
| `KV-CA-045` | Exchange Web Services Targeted Password Spray | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-045.md) |
| `KV-CA-046` | Anomalous Self-Service Password Reset Verification Failures | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-046.md) |
| `KV-CA-047` | Authentication Spray Targeting External Guest Identities | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-047.md) |
| `KV-CA-048` | ActiveSync Protocol Credential Spray From Foreign Network | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-048.md) |
| `KV-CA-049` | Coordinated Spray Across Both On-Premises AD and Entra ID | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-049.md) |
| `KV-CA-050` | High-Frequency HTTP 401 Failures Against Cloud Management API | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-050.md) |
| `KV-CA-051` | Non-Browser Process Accessing Browser Credential Database | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-051.md) |
| `KV-CA-052` | Signed Utility Invoked to Dump Credential Process Memory | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-052.md) |
| `KV-CA-053` | Command-Line Export of Local Account Security Hives | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-053.md) |
| `KV-CA-054` | Volume Shadow Copy Created to Extract Directory Database | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-054.md) |
| `KV-CA-055` | Directory Utility Invoked to Snapshot Active Directory Store | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-055.md) |
| `KV-CA-056` | Anomalous Process Reading Protected User Credential Keys | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-056.md) |
| `KV-CA-057` | Scripted Enumeration of Windows Credential Manager Vault | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-057.md) |
| `KV-CA-058` | Unauthorized Read or Copy of Local Password Manager Vault | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-058.md) |
| `KV-CA-059` | Browser Launched With Remote Debugging Port for Cookie Access | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-059.md) |
| `KV-CA-060` | Non-SSH Process Bulk Reading User Private Key Files | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-060.md) |
| `KV-CA-061` | Unauthorized Process Accessing Cloud CLI Credential Cache | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-061.md) |
| `KV-CA-062` | Unexpected Process Reading Linux Kerberos Ticket Cache | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-062.md) |
| `KV-CA-063` | macOS Security Utility Invoked to Dump Keychain Secrets | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-063.md) |
| `KV-CA-064` | Non-System Process Reading or Copying Linux Password Shadow | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-064.md) |
| `KV-CA-065` | Bulk Script Search for Cleartext Passwords in Config Files | `m365` | `NRT` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-065.md) |
| `KV-CA-066` | Unauthorized Read of Shell Command History Across Profiles | `m365` | `NRT` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-066.md) |
| `KV-CA-067` | Network Utility Exporting Cleartext Wireless Profile Keys | `m365` | `NRT` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-067.md) |
| `KV-CA-068` | Script Invoking Interactive Credential Prompt Outside Admin Tools | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-068.md) |
| `KV-CA-069` | Unsigned Driver Loaded Prior to Credential Process Access | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-069.md) |
| `KV-CA-070` | Authentication Policy Modified to Cache Cleartext Passwords | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-070.md) |
| `KV-CA-071` | Process Memory Dump File Written to Public or Temp Directory | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-071.md) |
| `KV-CA-072` | Unauthorized Process Accessing Kubernetes Client Credentials | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-072.md) |
| `KV-CA-073` | Unexpected Binary Reading Stored Source Control Credentials | `m365` | `NRT` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-073.md) |
| `KV-CA-074` | Suspicious Script Continuously Polling System Clipboard | `m365` | `NRT` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-074.md) |
| `KV-CA-075` | Non-Standard Process Extracting Saved Remote Desktop Secrets | `m365` | `NRT` | High | CredentialAccess | [Playbook](playbooks/kv-ca-075.md) |
| `KV-CA-076` | Anomalous Volume of Kerberos Service Ticket Requests | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-076.md) |
| `KV-CA-077` | Legacy RC4 Encryption Requested for Privileged Service Tickets | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-077.md) |
| `KV-CA-078` | Kerberos Ticket Requested Without Pre-Authentication | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-078.md) |
| `KV-CA-079` | Directory Replication Request From Non-Domain Controller Host | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-079.md) |
| `KV-CA-080` | Certificate Request Specifying Privileged Subject Alternative Name | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-080.md) |
| `KV-CA-081` | Certificate Template Modified to Allow Enrollee-Supplied Subject | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-081.md) |
| `KV-CA-082` | Key Credential Link Attribute Added to Privileged Directory Object | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess, Persistence | [Playbook](playbooks/kv-ca-082.md) |
| `KV-CA-083` | Kerberos Ticket Observed With Non-Standard Lifetime or Flags | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-083.md) |
| `KV-CA-084` | Machine Account Authenticating Over NTLM to Certificate Web Endpoint | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-084.md) |
| `KV-CA-085` | Single Principal Reading Bulk LAPS Local Administrator Passwords | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-085.md) |
| `KV-CA-086` | Group Managed Service Account Password Read From Unusual Host | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-086.md) |
| `KV-CA-087` | Hybrid Identity Sync Account Used Outside Designated Server | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-087.md) |
| `KV-CA-088` | Service Principal Name Attached to Standard User for Ticket Capture | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-088.md) |
| `KV-CA-089` | Domain Controller Machine Account Initiating Outbound SMB Auth | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-089.md) |
| `KV-CA-090` | Workstation Answering Broadcast Name Resolution to Capture Hashes | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-090.md) |
| `KV-CA-091` | Bulk LDAP Search Filtering Description Fields for Passwords | `m365_with_sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-091.md) |
| `KV-CA-092` | Automated Sweep of SYSVOL Policies for Legacy Credentials | `m365_with_sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-092.md) |
| `KV-CA-093` | Enterprise Certificate Authority Private Key Backup or Export | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-093.md) |
| `KV-CA-094` | Host Configured With Unconstrained Kerberos Delegation | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-094.md) |
| `KV-CA-095` | Resource-Based Constrained Delegation Added to Server Object | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess, Persistence | [Playbook](playbooks/kv-ca-095.md) |
| `KV-CA-096` | Unauthorized Read of ADFS Distributed Key Manager Container | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-096.md) |
| `KV-CA-097` | Anomalous S4U Impersonation Ticket Requested for Admin Account | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-097.md) |
| `KV-CA-098` | NTLM Network Logon Burst Across Hosts Using Stolen Hash | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-098.md) |
| `KV-CA-099` | PKINIT Authentication Using Externally Issued or Forged Cert | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-099.md) |
| `KV-CA-100` | Unplanned Modification or Replication Access on KRBTGT Account | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-100.md) |
| `KV-CA-101` | Anomalous Bulk Secret Retrieval From Azure Key Vault | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-101.md) |
| `KV-CA-102` | Cloud Instance Metadata Endpoint Token Extraction Anomaly | `m365_with_sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-102.md) |
| `KV-CA-103` | Key Vault Access Policy Modified Prior to Immediate Secret Read | `sentinel` | `Scheduled` | High | CredentialAccess, Persistence | [Playbook](playbooks/kv-ca-103.md) |
| `KV-CA-104` | Bulk Enumeration of Azure Storage Account Access Keys | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-104.md) |
| `KV-CA-105` | Bulk Retrieval of App Service Application Settings and Secrets | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-105.md) |
| `KV-CA-106` | Cluster-Wide Kubernetes Secrets Enumeration by Non-System User | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-106.md) |
| `KV-CA-107` | Azure Automation Runbook Exporting Credential Assets | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-107.md) |
| `KV-CA-108` | CI/CD Pipeline Modified to Export Secret Variable Groups | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-108.md) |
| `KV-CA-109` | Bulk Download of Key Vault Private Certificates | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-109.md) |
| `KV-CA-110` | Key Vault Network Restrictions Disabled Before Secret Access | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-110.md) |
| `KV-CA-111` | Primary Read-Write Keys Listed Across Cosmos DB Accounts | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-111.md) |
| `KV-CA-112` | Azure Container Registry Admin Credentials Listed by Unusual Caller | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-112.md) |
| `KV-CA-113` | Azure Function Master Host Keys Retrieved by Non-Owner | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-113.md) |
| `KV-CA-114` | OS Disk Snapshot Exported via SAS URL for Offline Extraction | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-114.md) |
| `KV-CA-115` | High-Volume SharePoint Search Queries for Credential Keywords | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-115.md) |
| `KV-CA-116` | Automated Graph API Scraping of Teams Messages for Secrets | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-116.md) |
| `KV-CA-117` | Anomalous Mailbox Search Targeting Password and VPN Terms | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-117.md) |
| `KV-CA-118` | Azure DevOps Service Connection Token Extracted via Pipeline | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-118.md) |
| `KV-CA-119` | Bulk Enumeration of Azure Logic App Trigger Secrets | `sentinel` | `Scheduled` | Medium | CredentialAccess | [Playbook](playbooks/kv-ca-119.md) |
| `KV-CA-120` | Workspace Shared Keys Listed by Non-Security Administrator | `sentinel` | `Scheduled` | High | CredentialAccess | [Playbook](playbooks/kv-ca-120.md) |
| `KV-DE-001` | Microsoft Defender Real-Time Monitoring Disabled | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-001.md) |
| `KV-DE-002` | Suspicious Broad Exclusion Path Added to Defender | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-002.md) |
| `KV-DE-003` | Windows Security or PowerShell Event Log Cleared | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-003.md) |
| `KV-DE-004` | Local System Audit Policy Disabled via Auditpol | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-004.md) |
| `KV-DE-005` | PowerShell AMSI Bypass Pattern Observed in Command Line | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-005.md) |
| `KV-DE-006` | Potential ETW Telemetry Tampering by Non-System Binary | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-006.md) |
| `KV-DE-007` | Rundll32 Executing Payload From User-Writable Path | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-007.md) |
| `KV-DE-008` | Regsvr32 Fetching Remote Scriptlet Payload | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-008.md) |
| `KV-DE-009` | Certutil Invoked to Download or Decode Payload | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-009.md) |
| `KV-DE-010` | Suspicious File Timestamp Modification on Executable | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-010.md) |
| `KV-DE-011` | Host Firewall Profile Disabled via Command Line | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-011.md) |
| `KV-DE-012` | Hidden PowerShell Window Executing Encoded Command | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-012.md) |
| `KV-DE-013` | System Binary Name Executed Outside System32 Directory | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-013.md) |
| `KV-DE-014` | Suspicious Process Spawned in Suspended State From Temp | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-014.md) |
| `KV-DE-015` | Unsigned Kernel Driver Loaded on Protected Endpoint | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-015.md) |
| `KV-DE-016` | Linux Shell History or Auth Log Cleared by User | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-016.md) |
| `KV-DE-017` | macOS Gatekeeper Enforcement Disabled via Spctl | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-017.md) |
| `KV-DE-018` | Endpoint Security Sensor Service Stopped or Tampered | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-018.md) |
| `KV-DE-019` | UAC Bypass Attempt via Auto-Elevated Utility | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-019.md) |
| `KV-DE-020` | WMIC Executing Remote XSL Script Payload | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-020.md) |
| `KV-DE-021` | Sentinel Automation Rule Disabled Outside Pipeline | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-021.md) |
| `KV-DE-022` | Azure Activity Log Alert Deleted by Non-Admin Pipeline | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-022.md) |
| `KV-DE-023` | Microsoft 365 Unified Audit Logging Disabled | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-023.md) |
| `KV-DE-024` | Azure Network Security Group Flow Logs Disabled | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-024.md) |
| `KV-DE-025` | Azure Storage Diagnostic Logging Turned Off | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-025.md) |
| `KV-DE-026` | Azure Key Vault Diagnostic Settings Removed | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-026.md) |
| `KV-DE-027` | Entra ID Conditional Access Policy Disabled or Deleted | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-027.md) |
| `KV-DE-028` | Bulk Deletion of Defender Custom Block Indicators | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-028.md) |
| `KV-DE-029` | Defender for Office Safe Links Policy Excluded Domain | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-029.md) |
| `KV-DE-030` | Exchange Anti-Phishing Policy Weakened or Bypassed | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-030.md) |
| `KV-DE-031` | Bulk Dismissal of High-Severity Defender Cloud Alerts | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-031.md) |
| `KV-DE-032` | Azure Monitor or Security Agent Removed From VM | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-032.md) |
| `KV-DE-033` | Kubernetes Audit Logging Policy Weakened on Cluster | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-033.md) |
| `KV-DE-034` | Azure WAF Switched From Prevention to Detection Mode | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-034.md) |
| `KV-DE-035` | Azure Firewall Rule Added Permitting Broad Egress | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-035.md) |
| `KV-DE-036` | Bulk Dismissal of High-Risk User Alerts in Entra ID | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-036.md) |
| `KV-DE-037` | High-Risk Cloud App Manually Marked Sanctioned | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-037.md) |
| `KV-DE-038` | Purview Data Loss Prevention Policy Disabled | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-038.md) |
| `KV-DE-039` | Mailbox or SharePoint Retention Policy Shortened | `m365_with_sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-039.md) |
| `KV-DE-040` | Azure SQL Server Auditing Policy Disabled | `sentinel` | `Scheduled` | High | DefenseEvasion | [Playbook](playbooks/kv-de-040.md) |
| `KV-DE-041` | BITSAdmin Invoked to Download Hidden Payload | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-041.md) |
| `KV-DE-042` | Execution of Payload Stored in NTFS Alternate Data Stream | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-042.md) |
| `KV-DE-043` | MSBuild Executing Inline Task From Non-Dev Path | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-043.md) |
| `KV-DE-044` | InstallUtil Invoked Against Unsigned Local Assembly | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-044.md) |
| `KV-DE-045` | CMSTP Executing Suspicious INF Profile Payload | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-045.md) |
| `KV-DE-046` | Forfiles Used for Indirect Command Execution | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-046.md) |
| `KV-DE-047` | Program Compatibility Assistant Spawning Script Host | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-047.md) |
| `KV-DE-048` | Linux Audit Daemon Stopped or Rules Flushed | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-048.md) |
| `KV-DE-049` | Container Process Invoking Host Namespace Entry | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-049.md) |
| `KV-DE-050` | System Proxy Auto-Config Modified to Unknown Host | `m365` | `NRT` | High | DefenseEvasion | [Playbook](playbooks/kv-de-050.md) |
| `KV-EX-001` | Volume Shadow Copies Deleted via Vssadmin or WMIC | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-001.md) |
| `KV-EX-002` | Windows Boot Recovery Disabled via Bcdedit | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-002.md) |
| `KV-EX-003` | Windows Backup Catalog Deleted via Wbadmin | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-003.md) |
| `KV-EX-004` | Rapid Mass File Modification Indicative of Ransomware | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-004.md) |
| `KV-EX-005` | Rclone Invoked to Sync Local Data to External Cloud | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-005.md) |
| `KV-EX-006` | Archiver Compressing Sensitive Directories in Temp | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-006.md) |
| `KV-EX-007` | Anomalous Bulk SharePoint or OneDrive File Downloads | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-007.md) |
| `KV-EX-008` | Bulk Mailbox Export or PST Creation in Exchange | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-008.md) |
| `KV-EX-009` | High-Volume Blob Exfiltration to Untrusted External IP | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-009.md) |
| `KV-EX-010` | Azure Recovery Services Backup Vault Modified or Deleted | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-010.md) |
| `KV-EX-011` | Azure Backup Soft-Delete Protection Disabled | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-011.md) |
| `KV-EX-012` | Azure SQL Database Exported to External Storage Account | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-012.md) |
| `KV-EX-013` | Multiple VM Disk Snapshots Exported Outside Subscription | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-013.md) |
| `KV-EX-014` | Key Vault Soft-Delete or Purge Protection Tampered | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-014.md) |
| `KV-EX-015` | Rapid Deletion of Multiple Azure Production Resources | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-015.md) |
| `KV-EX-016` | High-Volume Long Subdomain DNS Queries From Endpoint | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-016.md) |
| `KV-EX-017` | Curl or Wget Uploading Compressed Archive Externally | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-017.md) |
| `KV-EX-018` | Endpoint Uploading Data to Anonymous File-Sharing Host | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-018.md) |
| `KV-EX-019` | High-Volume Sensitive Document Copy to Removable Media | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-019.md) |
| `KV-EX-020` | Unapproved Consumer Cloud Sync Client Installed | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-020.md) |
| `KV-EX-021` | Bulk File Download Across Multiple Teams Channels | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-021.md) |
| `KV-EX-022` | Enterprise App Reading High Volume of Mailboxes via Graph | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-022.md) |
| `KV-EX-023` | Anomalous Bulk Export of Sensitive Power BI Reports | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-023.md) |
| `KV-EX-024` | Private Organization Repository Changed to Public | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-024.md) |
| `KV-EX-025` | Single Account Cloning Unusual Number of Git Repositories | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-025.md) |
| `KV-EX-026` | SCP or SFTP Transferring Large Archive to External IP | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-026.md) |
| `KV-EX-027` | AzCopy Pushing Local Data to Unrecognized Storage Account | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-027.md) |
| `KV-EX-028` | AWS CLI Syncing Corporate Files to External S3 Bucket | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-028.md) |
| `KV-EX-029` | Cipher Utility Invoked to Overwrite Deleted Disk Data | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-029.md) |
| `KV-EX-030` | Linux Shred or DD Invoked on Critical System Volumes | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-030.md) |
| `KV-EX-031` | Database or Backup Services Stopped Rapidly on Server | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-031.md) |
| `KV-EX-032` | Multiple Ransom Note Filenames Written Across Folders | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-032.md) |
| `KV-EX-033` | Bulk Deletion of Azure Storage Containers or Blobs | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-033.md) |
| `KV-EX-034` | Anomalous Bulk Deletion of Entra ID User Accounts | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-034.md) |
| `KV-EX-035` | Multiple Corporate Devices Issued Remote Wipe Command | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-035.md) |
| `KV-EX-036` | Production Kubernetes Namespace Deleted Unexpectedly | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-036.md) |
| `KV-EX-037` | Azure Cosmos DB Production Account Deletion Initiated | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-037.md) |
| `KV-EX-038` | Bulk Deletion of SharePoint Files or Document Libraries | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-038.md) |
| `KV-EX-039` | Single User Sharing Bulk Files With External Domains | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-039.md) |
| `KV-EX-040` | User Sending Unusual Volume of Large External Attachments | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-040.md) |
| `KV-EX-041` | Endpoint Posting Data to Chat Bot Webhook API | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-041.md) |
| `KV-EX-042` | Cleartext FTP Client Uploading Files to External Host | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-042.md) |
| `KV-EX-043` | Bulk Retrieval of BitLocker Recovery Keys From Entra ID | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-043.md) |
| `KV-EX-044` | Unauthorized Manage-BDE or Encryption Tool Invoked | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-044.md) |
| `KV-EX-045` | Multiple Virtual Machines Force-Stopped via PowerShell | `m365` | `NRT` | High | Exfiltration | [Playbook](playbooks/kv-ex-045.md) |
| `KV-EX-046` | Public Azure DNS Zone Deleted Outside Change Window | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-046.md) |
| `KV-EX-047` | Azure VPN or ExpressRoute Gateway Deleted Unexpectedly | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-047.md) |
| `KV-EX-048` | Customer-Managed Key Revoked on Production Storage | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-048.md) |
| `KV-EX-049` | Large eDiscovery Export Downloaded From Untrusted IP | `m365_with_sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-049.md) |
| `KV-EX-050` | Sudden Provisioning of High-Core GPU VMs in Unusual Region | `sentinel` | `Scheduled` | High | Exfiltration | [Playbook](playbooks/kv-ex-050.md) |
| `KV-IA-001` | Device Code Authentication From Untrusted Network | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-001.md) |
| `KV-IA-002` | Impossible Travel Between Successful Interactive Sign-Ins | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-002.md) |
| `KV-IA-003` | Sign-In From Known Residential Proxy or Anonymizer ASN | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-003.md) |
| `KV-IA-004` | Successful Legacy Authentication Protocol Sign-In | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-004.md) |
| `KV-IA-005` | Privileged Account Sign-In From First-Time Country | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-005.md) |
| `KV-IA-006` | Entra ID Authentication via Tor Exit Infrastructure | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-006.md) |
| `KV-IA-007` | Tier-0 Account Sign-In From Unmanaged Endpoint | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-007.md) |
| `KV-IA-008` | Dormant User Account Sudden Interactive Sign-In | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-008.md) |
| `KV-IA-009` | Automated Headless Browser User-Agent Authentication | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-009.md) |
| `KV-IA-010` | Scripted HTTP Client Library Sign-In by Human Account | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-010.md) |
| `KV-IA-011` | Admin Sign-In Completing Without Conditional Access Policy | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-011.md) |
| `KV-IA-012` | Single-Factor Sign-In to Azure Management Portal | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-012.md) |
| `KV-IA-013` | Executive Account Sign-In From Rare ISP Outside Baseline | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-013.md) |
| `KV-IA-014` | Interactive User Sign-In Originating From Bulletproof VPS | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-014.md) |
| `KV-IA-015` | Multiple Failed Sign-Ins Followed by Success From New IP | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-015.md) |
| `KV-IA-016` | Device OS Mismatch Against User-Agent String at Login | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-016.md) |
| `KV-IA-017` | Entra ID High-Risk Sign-In Allowed Without Remediation | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-017.md) |
| `KV-IA-018` | Non-Interactive Service Account Performing Interactive Login | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-018.md) |
| `KV-IA-019` | Emergency Break-Glass Account Sign-In Activity | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-019.md) |
| `KV-IA-020` | Simultaneous Sign-Ins From Three or More Geographies | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-020.md) |
| `KV-IA-021` | Unverified OAuth App Granted Mailbox Permissions | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-021.md) |
| `KV-IA-022` | Unverified OAuth App Granted SharePoint or OneDrive Access | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-022.md) |
| `KV-IA-023` | Multi-Tenant App Requesting Offline Access and Directory Read | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-023.md) |
| `KV-IA-024` | Tenant-Wide Spike in Device Code Authentication Attempts | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-024.md) |
| `KV-IA-025` | Resource Owner Password Credentials Flow Authentication | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-025.md) |
| `KV-IA-026` | Newly Redeemed B2B Guest Accessing Sensitive Apps Immediately | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-026.md) |
| `KV-IA-027` | B2B Guest Invitation Redeemed From Consumer Mail Provider | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-027.md) |
| `KV-IA-028` | First-Time External Enterprise App Sign-In Across Multiple Users | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-028.md) |
| `KV-IA-029` | Microsoft Graph Explorer Sign-In by Non-IT User | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-029.md) |
| `KV-IA-030` | First-Time Azure CLI or PowerShell Authentication by Standard User | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-030.md) |
| `KV-IA-031` | Cross-App Token Pivot Across First-Party Client Family | `sentinel` | `Scheduled` | High | InitialAccess, CredentialAccess | [Playbook](playbooks/kv-ia-031.md) |
| `KV-IA-032` | Service Principal Sign-In From Untrusted External IP | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-032.md) |
| `KV-IA-033` | Service Principal Authenticating to Unusual Target Resource | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-033.md) |
| `KV-IA-034` | Managed Identity Sign-In Originating Outside Azure Ranges | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-034.md) |
| `KV-IA-035` | Federated Sign-In With Anomalous Token Issuer Metadata | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-035.md) |
| `KV-IA-036` | Multiple Users Consenting to Identical New App Within 1 Hour | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-036.md) |
| `KV-IA-037` | Sudden Surge in Admin Consent Requests for Unknown App | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-037.md) |
| `KV-IA-038` | Workload Identity Flagged for Risky Sign-In Behavior | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-038.md) |
| `KV-IA-039` | External IP Probing Multiple Invalid Tenant Accounts | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-039.md) |
| `KV-IA-040` | Unfamiliar Sign-In Immediately Preceding App Registration | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-040.md) |
| `KV-IA-041` | Suspicious Email URL Click Followed by Anomalous Sign-In | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-041.md) |
| `KV-IA-042` | User Clicked Through Safe Links Warning Page | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-042.md) |
| `KV-IA-043` | URL Clicked Before Post-Delivery Phishing Removal | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-043.md) |
| `KV-IA-044` | Multi-Recipient Inbound Campaign With Embedded Image Lures | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-044.md) |
| `KV-IA-045` | Inbound HTML or SVG Attachment Delivered From First-Time Sender | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-045.md) |
| `KV-IA-046` | External Teams Message Containing High-Risk URL or File Share | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-046.md) |
| `KV-IA-047` | External Federated Account Messaging Multiple Internal Users | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-047.md) |
| `KV-IA-048` | Inbound Email Linking to External Anonymous Cloud Storage | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-048.md) |
| `KV-IA-049` | Email Link Click Leading to Newly Observed External Domain | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-049.md) |
| `KV-IA-050` | Thread Hijacking Reply From Compromised Partner Domain | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-050.md) |
| `KV-IA-051` | External Sender Spoofing Executive Display Name | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-051.md) |
| `KV-IA-052` | External Calendar Invitation Embedding Credential Harvest URL | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-052.md) |
| `KV-IA-053` | External OneDrive Share Download Correlated With Endpoint Launch | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-053.md) |
| `KV-IA-054` | E-Signature Impersonation Mail Delivering Non-Standard Domain | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-054.md) |
| `KV-IA-055` | Subscription Mail Bombing Followed by External Support Call | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-055.md) |
| `KV-IA-056` | Password-Protected Archive Attachment From Rare Sender | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-056.md) |
| `KV-IA-057` | Inbound Email Abusing Trusted Domain Open Redirect | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-057.md) |
| `KV-IA-058` | Inbound Phishing Hosted on Public Form or Note SaaS Platforms | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-058.md) |
| `KV-IA-059` | Internal Mailbox Sending Burst of Identical External URLs | `m365_with_sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-059.md) |
| `KV-IA-060` | Callback Phishing Invoice Lure Delivered to Finance Users | `m365_with_sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-060.md) |
| `KV-IA-061` | Web Browser Spawning Script or Command Interpreter | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-061.md) |
| `KV-IA-062` | Office Application Spawning Command or Script Host | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-062.md) |
| `KV-IA-063` | Script Execution Originating From Mounted Disk Image | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-063.md) |
| `KV-IA-064` | Archive Extractor Launching Script or Living-off-the-Land Binary | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-064.md) |
| `KV-IA-065` | Suspicious Command Executed via Run Dialog After Browser Activity | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-065.md) |
| `KV-IA-066` | Shortcut File Executing Remote Script or Network Binary | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-066.md) |
| `KV-IA-067` | HTML Application Host Fetching Remote Payload | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-067.md) |
| `KV-IA-068` | Windows Installer Executing Remote Package Silently | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-068.md) |
| `KV-IA-069` | OneNote Spawning Embedded Script or Binary Payload | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-069.md) |
| `KV-IA-070` | PDF Reader Launching Command Interpreter or Downloader | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-070.md) |
| `KV-IA-071` | Executable Launched Directly From Mail Attachment Cache | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-071.md) |
| `KV-IA-072` | Teams Desktop Client Spawning Script Host | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-072.md) |
| `KV-IA-073` | Unsigned Executable Launched From Downloads With Network Beaconing | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-073.md) |
| `KV-IA-074` | Script Execution Mimicking Browser Update Filename | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-074.md) |
| `KV-IA-075` | Script or Unsigned Binary Launched From Removable Media | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-075.md) |
| `KV-IA-076` | Windows Search Protocol Invoked Pointing to Remote Share | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-076.md) |
| `KV-IA-077` | Execution of Remote Payload Over WebDAV Mount | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-077.md) |
| `KV-IA-078` | Compiled HTML Help Process Spawning External Binary | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-078.md) |
| `KV-IA-079` | macOS Quarantine Attribute Stripped Prior to Execution | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-079.md) |
| `KV-IA-080` | Linux Remote Download Piped Directly Into Shell | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-080.md) |
| `KV-IA-081` | Execution of Unapproved Remote Monitoring and Management Tool | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-081.md) |
| `KV-IA-082` | Windows Quick Assist Launched by Non-Support User | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-082.md) |
| `KV-IA-083` | Portable AnyDesk Executed From User Profile Directory | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-083.md) |
| `KV-IA-084` | ScreenConnect Client Connecting to Unrecognized Relay Domain | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-084.md) |
| `KV-IA-085` | Unauthorized Ngrok Reverse Tunnel Established on Endpoint | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-085.md) |
| `KV-IA-086` | Unauthorized Cloudflared Tunnel Launched Outside Approved Hosts | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-086.md) |
| `KV-IA-087` | VS Code Dev Tunnel Started on Non-Developer Workstation | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-087.md) |
| `KV-IA-088` | Unauthorized Mesh VPN Client Installed on Corporate Endpoint | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-088.md) |
| `KV-IA-089` | Outbound SSH Connection Configuring Remote Port Forwarding | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-089.md) |
| `KV-IA-090` | Successful Remote Desktop Logon From Public Internet IP | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-090.md) |
| `KV-IA-091` | RDP Client Launching Downloaded Connection File to External Host | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-091.md) |
| `KV-IA-092` | Unauthorized TeamViewer Session Initiated on Endpoint | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-092.md) |
| `KV-IA-093` | Unauthorized RustDesk Remote Control Binary Detected | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-093.md) |
| `KV-IA-094` | Unapproved Splashtop Streamer Execution on Endpoint | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-094.md) |
| `KV-IA-095` | Unapproved Atera or TacticalRMM Agent Deployment | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-095.md) |
| `KV-IA-096` | Silent Installation of Remote Support MSI From Temp Path | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-096.md) |
| `KV-IA-097` | Suspicious User-Space Tunneling Proxy Execution | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-097.md) |
| `KV-IA-098` | Remote Access Gateway Spawning Unexpected System Shell | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-098.md) |
| `KV-IA-099` | Inbound WinRM Management Session From External Network | `m365` | `NRT` | High | InitialAccess | [Playbook](playbooks/kv-ia-099.md) |
| `KV-IA-100` | Unapproved Zoho Assist Remote Support Connection | `m365` | `NRT` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-100.md) |
| `KV-IA-101` | High-Volume Anonymous Read Against Public Azure Blob Storage | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-101.md) |
| `KV-IA-102` | Shared Access Signature Token Used From Untrusted External IP | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-102.md) |
| `KV-IA-103` | WAF Exploit Probe Followed by Successful HTTP 200 Response | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-103.md) |
| `KV-IA-104` | Azure SQL Firewall Brute-Force Followed by Successful Logon | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-104.md) |
| `KV-IA-105` | Network Security Group Opened Management Ports to Internet | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-105.md) |
| `KV-IA-106` | Azure App Service Kudu SCM Access From Untrusted IP | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-106.md) |
| `KV-IA-107` | Kubernetes API Server Accessed by Anonymous Principal | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-107.md) |
| `KV-IA-108` | External Access to Exposed Kubernetes Dashboard Endpoint | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-108.md) |
| `KV-IA-109` | Unauthenticated Container Registry Pull From External IP | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-109.md) |
| `KV-IA-110` | Azure API Management Subscription Key Enumeration Burst | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-110.md) |
| `KV-IA-111` | Azure Function Admin Key Invocation From Unknown Network | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-111.md) |
| `KV-IA-112` | Web Server Worker Process Launching System Command Shell | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-112.md) |
| `KV-IA-113` | Unexpected Script File Written to Web Application Root | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-113.md) |
| `KV-IA-114` | Azure DevOps Personal Access Token Used From New Geography | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-114.md) |
| `KV-IA-115` | Self-Hosted CI Runner Triggered by External Fork Pull Request | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-115.md) |
| `KV-IA-116` | Perimeter VPN Gateway Distributed Authentication Spray | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-116.md) |
| `KV-IA-117` | Perimeter IPS Critical Exploit Hit With Outbound Follow-On | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-117.md) |
| `KV-IA-118` | Linux Cloud VM SSH Brute-Force Followed by Root or Sudo Login | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-118.md) |
| `KV-IA-119` | Azure Bastion Session Established From Unrecognized Network | `sentinel` | `Scheduled` | Medium | InitialAccess | [Playbook](playbooks/kv-ia-119.md) |
| `KV-IA-120` | Azure Front Door Injection Probe Returning Non-Blocked Payload | `sentinel` | `Scheduled` | High | InitialAccess | [Playbook](playbooks/kv-ia-120.md) |
| `KV-LM-001` | PsExec or Remote Service Execution Across Endpoints | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-001.md) |
| `KV-LM-002` | WMI Invoked to Spawn Process on Remote Host | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-002.md) |
| `KV-LM-003` | PowerShell Remoting Initiated From Non-Admin Workstation | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-003.md) |
| `KV-LM-004` | Executable Written to Remote Administrative SMB Share | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-004.md) |
| `KV-LM-005` | Scheduled Task Created Remotely via Schtasks | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-005.md) |
| `KV-LM-006` | Remote Windows Service Created via SC Utility | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-006.md) |
| `KV-LM-007` | DCOM Application Spawning Shell on Remote Endpoint | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-007.md) |
| `KV-LM-008` | Workstation Initiating RDP Connections to Multiple Peers | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-008.md) |
| `KV-LM-009` | Terminal Services Session Hijack via Tscon Utility | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-009.md) |
| `KV-LM-010` | Single Internal Host Sweeping SSH Across Subnet | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-010.md) |
| `KV-LM-011` | Rapid Mounting of Multiple Remote Network Shares | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-011.md) |
| `KV-LM-012` | Command Pattern Matching Remote SMB Shell Execution | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-012.md) |
| `KV-LM-013` | WMI Provider Host Spawning Encoded Command Output | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-013.md) |
| `KV-LM-014` | WinRS Utility Invoked to Execute Remote Command | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-014.md) |
| `KV-LM-015` | Remote Desktop Shadowing Initiated Without Consent | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-015.md) |
| `KV-LM-016` | Endpoint Running Internal SOCKS Proxy Listener | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-016.md) |
| `KV-LM-017` | Netsh Portproxy Rule Added for Internal Forwarding | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-017.md) |
| `KV-LM-018` | SSH Client Establishing Local Port Forward to Server | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-018.md) |
| `KV-LM-019` | WinRM Session Originating From Non-Windows Host | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-019.md) |
| `KV-LM-020` | Single Account Authenticating to Unusual Host Count | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-020.md) |
| `KV-LM-021` | Single Source Triggering NTLM Admin Logons Across Fleet | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-021.md) |
| `KV-LM-022` | Unapproved Configuration Manager Script Pushed Broadly | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-022.md) |
| `KV-LM-023` | Group Policy Modified to Push Immediate Scheduled Task | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-023.md) |
| `KV-LM-024` | Unauthorized Intune PowerShell Script Deployed Broadly | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-024.md) |
| `KV-LM-025` | Single Caller Executing VM RunCommand Across Multiple VMs | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-025.md) |
| `KV-LM-026` | Azure VM Serial Console Accessed by Unusual Principal | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-026.md) |
| `KV-LM-027` | Single User Pivoting Across Multiple VMs via Bastion | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-027.md) |
| `KV-LM-028` | Interactive Shell Exec Invoked Across Multiple AKS Pods | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-028.md) |
| `KV-LM-029` | Privileged Host-Namespace Pod Deployed in AKS Cluster | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-029.md) |
| `KV-LM-030` | Caller Accessing New Azure Subscription Immediately Post-Grant | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-030.md) |
| `KV-LM-031` | Cloud Admin Account Triggering On-Premises Arc Command | `sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-031.md) |
| `KV-LM-032` | SQL Server xp_cmdshell Enabled for Remote Execution | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-032.md) |
| `KV-LM-033` | Anomalous Cross-Server Query via SQL Linked Server | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-033.md) |
| `KV-LM-034` | Unapproved VNC Connection Between Internal Endpoints | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-034.md) |
| `KV-LM-035` | RMM Tool Launching Shells Across Multiple Internal Hosts | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-035.md) |
| `KV-LM-036` | Suspicious Remote Named Pipe Execution Pattern | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-036.md) |
| `KV-LM-037` | Directory Host Enumeration Followed by SMB Admin Mount | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-037.md) |
| `KV-LM-038` | RDP Logon Using Restricted Admin Mode From Workstation | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-038.md) |
| `KV-LM-039` | Single SSH Key Authenticating Across Unrelated Linux VMs | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-039.md) |
| `KV-LM-040` | Unauthorized Ansible Execution Targeting Production Fleet | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-040.md) |
| `KV-LM-041` | PowerShell Invoke-Command Targeting Remote Subnet | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-041.md) |
| `KV-LM-042` | MMC Launching Remote Management Session From Temp | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-042.md) |
| `KV-LM-043` | Robocopy Staging Binaries to Remote C$ or ADMIN$ Share | `m365` | `NRT` | High | LateralMovement | [Playbook](playbooks/kv-lm-043.md) |
| `KV-LM-044` | Certificate Authentication Used on First-Time Server | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-044.md) |
| `KV-LM-045` | Build Agent Executing Commands Against Internal Network | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-045.md) |
| `KV-LM-046` | Remote PowerShell Session Opened to Exchange Server | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-046.md) |
| `KV-LM-047` | Non-Admin Workstation Accessing Domain Controller Admin Share | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-047.md) |
| `KV-LM-048` | Unusual Interactive Logon to Enterprise Backup Server | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-048.md) |
| `KV-LM-049` | Workstation Accessing Hypervisor Management Interface | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-049.md) |
| `KV-LM-050` | Direct Server RDP Connection Bypassing Approved Jumpbox | `m365_with_sentinel` | `Scheduled` | High | LateralMovement | [Playbook](playbooks/kv-lm-050.md) |
| `KV-PE-001` | Secret or Certificate Added to Entra ID Application | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-001.md) |
| `KV-PE-002` | Privileged Directory Role Assigned Outside Approved Process | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-002.md) |
| `KV-PE-003` | New Federated Identity Domain Added or Modified | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-003.md) |
| `KV-PE-004` | Secondary MFA Device Registered From Unfamiliar Network | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-004.md) |
| `KV-PE-005` | User or Group Excluded From Conditional Access Policy | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-005.md) |
| `KV-PE-006` | Trusted Named Location Expanded With External IP Range | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-006.md) |
| `KV-PE-007` | New Owner Attached to High-Privilege Enterprise Application | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-007.md) |
| `KV-PE-008` | Federated Identity Credential Added to App Registration | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-008.md) |
| `KV-PE-009` | Account Added to Role-Assignable Security Group | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-009.md) |
| `KV-PE-010` | External B2B Guest Granted Directory Administrative Role | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-010.md) |
| `KV-PE-011` | Permanent Active Privileged Role Bypassing PIM Eligibility | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-011.md) |
| `KV-PE-012` | High-Privilege Graph Application Permission Granted to App | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-012.md) |
| `KV-PE-013` | New Cloud-Only Account Created and Granted Admin Rights | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-013.md) |
| `KV-PE-014` | Cross-Tenant Access Policy Modified to Trust External Tenant | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-014.md) |
| `KV-PE-015` | Temporary Access Pass Issued for Privileged Account | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-015.md) |
| `KV-PE-016` | Unmanaged Personal Device Registered After Risky Sign-In | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-016.md) |
| `KV-PE-017` | Administrative Unit Role Assigned to Unapproved Account | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-017.md) |
| `KV-PE-018` | Unplanned Seamless SSO Account Modification Detected | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-018.md) |
| `KV-PE-019` | External Redirect URI Added to Enterprise Application | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-019.md) |
| `KV-PE-020` | Previously Disabled Account Re-Enabled Outside Provisioning | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-020.md) |
| `KV-PE-021` | Recovery Phone or Email Changed Immediately After Risky Login | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-021.md) |
| `KV-PE-022` | Dynamic Group Membership Rule Altered on Privileged Group | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-022.md) |
| `KV-PE-023` | Hardware Security Key Registered From Rare Geography | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-023.md) |
| `KV-PE-024` | Custom Directory Role Created With Credential Write Rights | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-024.md) |
| `KV-PE-025` | External B2B Direct Connect Trust Enabled Without Approval | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-025.md) |
| `KV-PE-026` | Unapproved Entra Application Proxy Connector Registered | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-026.md) |
| `KV-PE-027` | New Pass-Through Authentication Agent Registered in Tenant | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-027.md) |
| `KV-PE-028` | PIM Role Activation Approval or MFA Requirement Disabled | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-028.md) |
| `KV-PE-029` | Tenant User Consent Policy Weakened to Allow Unverified Apps | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-029.md) |
| `KV-PE-030` | On-Premises Privileged Group Membership Change Synced to Cloud | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-030.md) |
| `KV-PE-031` | Exchange Inbox Rule Hiding or Forwarding Messages | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-031.md) |
| `KV-PE-032` | FullAccess or SendAs Mailbox Delegation Added | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-032.md) |
| `KV-PE-033` | Mailbox Forwarding Address Set to External Domain | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-033.md) |
| `KV-PE-034` | Org-Wide Exchange Transport Rule Copying Mail Externally | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-034.md) |
| `KV-PE-035` | Mailbox Folder Permissions Expanded to Broad Internal Access | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-035.md) |
| `KV-PE-036` | Power Automate Flow Created Exporting Mail or Files Externally | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-036.md) |
| `KV-PE-037` | Unapproved Outlook Web Add-In Installed Across Mailboxes | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-037.md) |
| `KV-PE-038` | Exchange Application Access Policy Modified or Removed | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-038.md) |
| `KV-PE-039` | Account Added to Exchange Organization Management Group | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-039.md) |
| `KV-PE-040` | Unauthorized User Assigned Purview eDiscovery Manager Role | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-040.md) |
| `KV-PE-041` | External or Unexpected User Added as SharePoint Site Admin | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-041.md) |
| `KV-PE-042` | Legacy SharePoint App-Only Principal Registered | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-042.md) |
| `KV-PE-043` | Persistent Anonymous Sharing Link Created on Sensitive Folder | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-043.md) |
| `KV-PE-044` | Unapproved Teams Incoming or Outgoing Webhook Configured | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-044.md) |
| `KV-PE-045` | Custom Teams Application Sideloaded Outside Catalog | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-045.md) |
| `KV-PE-046` | New Exchange Inbound or Outbound Mail Connector Created | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-046.md) |
| `KV-PE-047` | Unapproved Accepted Mail Domain Configured in Exchange | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-047.md) |
| `KV-PE-048` | Mailbox Audit Logging Disabled or Bypassed for User | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-048.md) |
| `KV-PE-049` | Power Platform Custom Connector Pointing to External Endpoint | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-049.md) |
| `KV-PE-050` | Suspicious Graph Change Notification Subscription on Mailbox | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-050.md) |
| `KV-PE-051` | Unapproved AI Agent Published With Broad Data Connectors | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-051.md) |
| `KV-PE-052` | Tenant SharePoint External Sharing Restrictions Weakened | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-052.md) |
| `KV-PE-053` | External Guest Added to Sensitive Private Teams Channel | `m365_with_sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-053.md) |
| `KV-PE-054` | Exchange Journaling Rule Added Routing Copy Externally | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-054.md) |
| `KV-PE-055` | Automated Sweep Rule Moving Security Alerts to Deleted Items | `m365_with_sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-055.md) |
| `KV-PE-056` | Scheduled Task Created Executing Payload in User Directory | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-056.md) |
| `KV-PE-057` | New System Service Configured With Binary in Temp or User Path | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-057.md) |
| `KV-PE-058` | Startup Run Entry Pointing to Script Host or Encoded Command | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-058.md) |
| `KV-PE-059` | Script or Shortcut Written to User or Common Startup Folder | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-059.md) |
| `KV-PE-060` | Persistent WMI Event Consumer Registered Outside Management | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-060.md) |
| `KV-PE-061` | New Local User Created and Added to Administrators Group | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-061.md) |
| `KV-PE-062` | PowerShell Profile Script Modified by Unexpected Process | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-062.md) |
| `KV-PE-063` | COM Registration Redirected to Unsigned User-Writable Library | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-063.md) |
| `KV-PE-064` | Image Execution Option Debugger Attached to System Binary | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-064.md) |
| `KV-PE-065` | Logon Shell or Userinit Configuration Altered | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-065.md) |
| `KV-PE-066` | Signed Binary Loading Unsigned Library From Non-System Folder | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-066.md) |
| `KV-PE-067` | Background Transfer Job Configured With Notification Command | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-067.md) |
| `KV-PE-068` | Custom Security Support Provider Registered on Endpoint | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-068.md) |
| `KV-PE-069` | Unauthorized Port Monitor Library Registered in Print Spooler | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-069.md) |
| `KV-PE-070` | Existing Windows Service Binary Path Reconfigured to Script | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-070.md) |
| `KV-PE-071` | Browser Launched Loading Unpacked Local Extension Directory | `m365` | `NRT` | Medium | Persistence | [Playbook](playbooks/kv-pe-071.md) |
| `KV-PE-072` | File Written to Office Startup Template Directory | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-072.md) |
| `KV-PE-073` | Active Setup Stub Path Registered Pointing to User Binary | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-073.md) |
| `KV-PE-074` | Custom Helper Library Registered With Network Shell Utility | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-074.md) |
| `KV-PE-075` | Global Application Initialization Library Modified | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-075.md) |
| `KV-PE-076` | Runtime Profiler Environment Variable Set for Persistence | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-076.md) |
| `KV-PE-077` | User Logon Script Environment Entry Configured | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-077.md) |
| `KV-PE-078` | SSH Authorized Keys File Modified by Unexpected Process | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-078.md) |
| `KV-PE-079` | Linux Cron Job Created Executing Remote or Temp Script | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-079.md) |
| `KV-PE-080` | Custom Systemd Service Unit Dropped Outside Package Manager | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-080.md) |
| `KV-PE-081` | Linux Shell Initialization Script Modified With Network Command | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-081.md) |
| `KV-PE-082` | Shared Library Preload Configuration Modified on Linux Host | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-082.md) |
| `KV-PE-083` | Unsigned macOS LaunchAgent or LaunchDaemon Property List Added | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-083.md) |
| `KV-PE-084` | macOS Login Hook or Login Item Added via Command Line | `m365` | `NRT` | Medium | Persistence | [Playbook](playbooks/kv-pe-084.md) |
| `KV-PE-085` | Remote Desktop Service Enabled Locally on Workstation | `m365` | `NRT` | Medium | Persistence | [Playbook](playbooks/kv-pe-085.md) |
| `KV-PE-086` | Local Account Configured to Hide From Interactive Logon Screen | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-086.md) |
| `KV-PE-087` | System Accessibility Executable Replaced or Debugged | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-087.md) |
| `KV-PE-088` | Windows Time Service Provider Library Path Altered | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-088.md) |
| `KV-PE-089` | Windows Subsystem for Linux Used to Maintain Background Task | `m365` | `NRT` | Medium | Persistence | [Playbook](playbooks/kv-pe-089.md) |
| `KV-PE-090` | Common Desktop or Taskbar Shortcut Modified to Launch Script | `m365` | `NRT` | High | Persistence | [Playbook](playbooks/kv-pe-090.md) |
| `KV-PE-091` | Azure VM Custom Script Extension Deployed Outside Pipeline | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-091.md) |
| `KV-PE-092` | Owner or User Access Admin Role Assigned at Subscription Scope | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-092.md) |
| `KV-PE-093` | Unauthorized Azure Automation Runbook Created or Published | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-093.md) |
| `KV-PE-094` | Unapproved Azure Automation Webhook Attached to Runbook | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-094.md) |
| `KV-PE-095` | Unexpected Hybrid Server Onboarded to Azure Arc | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-095.md) |
| `KV-PE-096` | Azure Arc Run Command or Script Extension Executed on Server | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-096.md) |
| `KV-PE-097` | Azure VM RunCommand Action Executed by Non-Pipeline Caller | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-097.md) |
| `KV-PE-098` | High-Privilege User-Assigned Managed Identity Attached to VM | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-098.md) |
| `KV-PE-099` | External Azure Lighthouse Managed Services Delegation Created | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-099.md) |
| `KV-PE-100` | Global Admin Elevated Access to Root Management Group | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-100.md) |
| `KV-PE-101` | Custom Azure RBAC Role Created With Wildcard Actions | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-101.md) |
| `KV-PE-102` | Azure Logic App Workflow Altered With External HTTP Action | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-102.md) |
| `KV-PE-103` | Unapproved Direct Code Deployment to Azure Function App | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-103.md) |
| `KV-PE-104` | Kubernetes Cluster Admin Role Binding Created for New Subject | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-104.md) |
| `KV-PE-105` | Privileged Kubernetes DaemonSet Deployed Outside Approved Repo | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-105.md) |
| `KV-PE-106` | Kubernetes Admission Webhook Registered Pointing Externally | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-106.md) |
| `KV-PE-107` | Unauthorized Container Registry Build Task or Webhook Added | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-107.md) |
| `KV-PE-108` | Storage Account Access Policy Created With Long-Lived SAS | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-108.md) |
| `KV-PE-109` | Azure SQL Server Entra ID Administrator Account Replaced | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-109.md) |
| `KV-PE-110` | Azure SQL Firewall Rule Added Allowing External IP Access | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-110.md) |
| `KV-PE-111` | VM Access Extension Used to Reset Local Admin or Add SSH Key | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-111.md) |
| `KV-PE-112` | Microsoft Sentinel Analytics Rule Disabled or Deleted | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-112.md) |
| `KV-PE-113` | Azure Diagnostic Logging Setting Removed From Resource | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-113.md) |
| `KV-PE-114` | Long-Lived Personal Access Token Created in Azure DevOps | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-114.md) |
| `KV-PE-115` | Unapproved Self-Hosted Build Agent Registered in Pool | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-115.md) |
| `KV-PE-116` | Write-Enabled Deploy Key or Webhook Added to Production Repo | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-116.md) |
| `KV-PE-117` | Virtual Network Peering Created to Unrecognized Subscription | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-117.md) |
| `KV-PE-118` | Unauthorized Modification of Public Azure DNS Zone Records | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-118.md) |
| `KV-PE-119` | Microsoft Defender for Cloud Pricing Tier Downgraded | `sentinel` | `Scheduled` | High | Persistence | [Playbook](playbooks/kv-pe-119.md) |
| `KV-PE-120` | Security Baseline Azure Policy Exemption Created at Broad Scope | `sentinel` | `Scheduled` | Medium | Persistence | [Playbook](playbooks/kv-pe-120.md) |
