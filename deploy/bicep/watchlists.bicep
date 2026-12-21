param workspaceName string

@description('Sample KestrelVault watchlists. Replace sample rows with tenant-verified values before production use.')
var watchlists = [
  {
    alias: 'kv_trusted_asns'
    displayName: 'KestrelVault Trusted ASNs'
    searchKey: 'AutonomousSystemNumber'
    rawContent: 'AutonomousSystemNumber,Description\n64512,Corporate SASE Primary Egress\n64513,Corporate VPN Secondary Egress\n'
  }
  {
    alias: 'kv_approved_oauth_apps'
    displayName: 'KestrelVault Approved OAuth Apps'
    searchKey: 'AppDisplayName'
    rawContent: 'AppDisplayName,AppId\nContoso HR Portal,00000000-0000-0000-0000-000000000001\nContoso IT ServiceDesk,00000000-0000-0000-0000-000000000002\n'
  }
  {
    alias: 'kv_approved_automation'
    displayName: 'KestrelVault Approved Automation Principals'
    searchKey: 'PrincipalName'
    rawContent: 'PrincipalName,Owner\nsp-kestrelvault-cd@contoso.com,SOC Engineering\nsp-terraform-prod@contoso.com,Cloud Platform\n'
  }
  {
    alias: 'kv_tier0_accounts'
    displayName: 'KestrelVault Tier-0 Accounts'
    searchKey: 'UserPrincipalName'
    rawContent: 'UserPrincipalName,Role\nbreakglass01@contoso.com,Global Administrator\nadmin.sec@contoso.com,Privileged Role Administrator\n'
  }
  {
    alias: 'kv_authorized_rmm'
    displayName: 'KestrelVault Authorized RMM Tools'
    searchKey: 'FileName'
    rawContent: 'FileName,Vendor\nIntuneManagementExtension.exe,Microsoft\n'
  }
  {
    alias: 'kv_trusted_ips'
    displayName: 'KestrelVault Trusted Egress IPs'
    searchKey: 'IPAddress'
    rawContent: 'IPAddress,Description\n198.51.100.10,Corporate NAT Egress\n203.0.113.10,Approved Admin Jump Host\n'
  }
  {
    alias: 'kv_break_glass_accounts'
    displayName: 'KestrelVault Break-Glass Accounts'
    searchKey: 'UserPrincipalName'
    rawContent: 'UserPrincipalName,Reason\nbreakglass01@contoso.com,Emergency Global Administrator Access\nbreakglass02@contoso.com,Emergency Global Administrator Access\n'
  }
  {
    alias: 'kv_vip_users'
    displayName: 'KestrelVault VIP Users'
    searchKey: 'UserPrincipalName'
    rawContent: 'UserPrincipalName,DisplayName\nexecutive.one@contoso.com,Executive One\nexecutive.two@contoso.com,Executive Two\n'
  }
]

resource sentinelWatchlists 'Microsoft.OperationalInsights/workspaces/providers/watchlists@2023-11-01' = [
  for wl in watchlists: {
    name: '${workspaceName}/Microsoft.SecurityInsights/${wl.alias}'
    properties: {
      displayName: wl.displayName
      provider: 'KestrelVault'
      source: 'Local file'
      watchlistAlias: wl.alias
      itemsSearchKey: wl.searchKey
      contentType: 'Text/Csv'
      numberOfLinesToSkip: 0
      rawContent: wl.rawContent
    }
  }
]
