targetScope = 'resourceGroup'

@description('Name of the existing Microsoft Sentinel Log Analytics workspace in this resource group.')
param workspaceName string

@description('Azure region used for deployment metadata. Defaults to the resource group location.')
param location string = resourceGroup().location

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

module sentinelRules '../compiled/sentinel_arm/kestrelvault_sentinel_bundle.json' = {
  name: 'kestrelvault-rules-${uniqueString(resourceGroup().id, workspaceName)}'
  params: {
    workspaceName: workspaceName
  }
}

output workspaceId string = workspace.id
output targetLocation string = location
output ruleBundle string = 'deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json'
