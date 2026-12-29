/**
 * Pure analytics & bundle-export helpers for the KestrelVault Interactive Detection Explorer.
 * Zero external dependencies; works in both browser (<script>) and Node ESM tests.
 */

export const TACTIC_PILLARS = [
  'InitialAccess',
  'CredentialAccess',
  'Persistence',
  'DefenseEvasion',
  'LateralMovement',
  'Exfiltration',
];

export function filterRules(rules, criteria = {}) {
  const q = String(criteria.q || '').trim().toLowerCase();
  const plat = criteria.platform || '';
  const tier = criteria.tier || '';
  const tac = criteria.tactic || '';
  const sev = criteria.severity || '';
  const conn = criteria.connector || '';
  const tech = criteria.technique || '';
  const activeConnectors = Array.isArray(criteria.activeConnectors) && criteria.activeConnectors.length
    ? new Set(criteria.activeConnectors)
    : null;

  return (rules || []).filter((r) => {
    if (plat && r.platform !== plat) return false;
    if (tier && r.deployment_tier !== tier) return false;
    if (sev && r.severity !== sev) return false;
    if (tac && !(r.tactics || []).includes(tac)) return false;
    if (conn && !(r.required_data_connectors || []).includes(conn)) return false;
    if (tech && !(r.techniques || []).includes(tech)) return false;
    if (activeConnectors) {
      const req = r.required_data_connectors || [];
      if (req.length && !req.every((c) => activeConnectors.has(c))) return false;
    }
    if (!q) return true;
    const hay = [
      r.id, r.name, r.platform, r.deployment_tier,
      ...(r.tactics || []), ...(r.techniques || []),
      ...(r.tables || []), ...(r.required_data_connectors || []),
      ...(r.watchlists || []),
    ].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

export function buildHeatmapData(rules) {
  const byTactic = new Map();
  for (const t of TACTIC_PILLARS) byTactic.set(t, new Map());
  for (const r of rules || []) {
    const tactics = (r.tactics || []).filter((t) => byTactic.has(t));
    const techs = r.techniques || [];
    for (const tac of tactics) {
      const map = byTactic.get(tac);
      for (const tech of techs) {
        const entry = map.get(tech) || { technique: tech, count: 0, high: 0, core: 0, ruleIds: [] };
        entry.count += 1;
        if (r.severity === 'High' || r.severity === 'Critical') entry.high += 1;
        if (r.deployment_tier === 'core') entry.core += 1;
        entry.ruleIds.push(r.id);
        map.set(tech, entry);
      }
    }
  }
  return TACTIC_PILLARS.map((tactic) => {
    const cells = [...byTactic.get(tactic).values()].sort((a, b) => b.count - a.count || a.technique.localeCompare(b.technique));
    const tacticRules = (rules || []).filter((r) => (r.tactics || []).includes(tactic));
    return {
      tactic,
      ruleCount: tacticRules.length,
      techniqueCount: cells.length,
      cells,
    };
  });
}

export function computePurpleScorecard(rules) {
  return TACTIC_PILLARS.map((tactic) => {
    const subset = (rules || []).filter((r) => (r.tactics || []).includes(tactic));
    const core = subset.filter((r) => r.deployment_tier === 'core').length;
    const standard = subset.filter((r) => r.deployment_tier === 'standard').length;
    const tuning = subset.filter((r) => r.deployment_tier === 'tuning_required').length;
    const high = subset.filter((r) => r.severity === 'High' || r.severity === 'Critical').length;
    const techniques = new Set(subset.flatMap((r) => r.techniques || [])).size;
    const readinessScore = subset.length
      ? Math.min(100, Math.round(((core * 1.0 + standard * 0.8 + tuning * 0.5) / subset.length) * 100))
      : 0;
    return { tactic, total: subset.length, core, standard, tuning, high, techniques, readinessScore };
  });
}

export function computeConnectorReadiness(allRules, enabledConnectors) {
  const enabled = new Set(enabledConnectors || []);
  const allTechs = new Set((allRules || []).flatMap((r) => r.techniques || []));
  const readyRules = (allRules || []).filter((r) => {
    const req = r.required_data_connectors || [];
    return req.length === 0 || req.every((c) => enabled.has(c));
  });
  const coveredTechs = new Set(readyRules.flatMap((r) => r.techniques || []));
  return {
    totalRules: (allRules || []).length,
    readyRules: readyRules.length,
    ruleCoveragePct: allRules && allRules.length ? Math.round((readyRules.length / allRules.length) * 1000) / 10 : 0,
    coveredTechniques: coveredTechs.size,
    totalTechniques: allTechs.size,
    techniqueCoveragePct: allTechs.size ? Math.round((coveredTechs.size / allTechs.size) * 1000) / 10 : 0,
  };
}

export function generateFilteredNavigatorLayer(rules, label = 'KestrelVault Filtered Coverage') {
  const techMap = new Map();
  for (const r of rules || []) {
    for (const t of r.techniques || []) {
      const list = techMap.get(t) || [];
      list.push(r.id);
      techMap.set(t, list);
    }
  }
  const techniques = [...techMap.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([techniqueID, ids]) => ({
      techniqueID,
      score: ids.length,
      comment: `Covered by ${ids.length} rule(s): ${ids.sort().join(', ')}`,
      enabled: true,
    }));
  const maxScore = techniques.reduce((m, t) => Math.max(m, t.score), 1);
  return {
    name: label,
    versions: { attack: '15', navigator: '5.0', layer: '4.5' },
    domain: 'enterprise-attack',
    description: `Custom KestrelVault MITRE ATT&CK v15 layer for ${rules.length} selected rule(s).`,
    gradient: { colors: ['#ffe766', '#ff9f1c', '#2ec4b6'], minValue: 0, maxValue: maxScore },
    techniques,
  };
}

export function generateDeploymentBundle(rules, opts = {}) {
  const disabled = opts.disabled !== false;
  const list = rules || [];
  const connectors = [...new Set(list.flatMap((r) => r.required_data_connectors || []))].sort();
  const watchlists = [...new Set(list.flatMap((r) => r.watchlists || []))].sort();
  const tables = [...new Set(list.flatMap((r) => r.tables || []))].sort();
  const tiers = [...new Set(list.map((r) => r.deployment_tier).filter(Boolean))].sort();
  const sentinelRules = list.filter((r) => r.platform === 'sentinel' || r.platform === 'm365_with_sentinel');
  const defenderRules = list.filter((r) => r.platform === 'm365' || r.platform === 'm365_with_sentinel');

  const yamlLines = [
    '# KestrelVault Custom Deployment Manifest',
    `# Generated for ${list.length} selected detection rule(s)`,
    `audit_mode_disabled: ${disabled ? 'true' : 'false'}`,
    `total_rules: ${list.length}`,
    'required_data_connectors:',
    ...(connectors.length ? connectors.map((c) => `  - ${c}`) : ['  - none']),
    'required_watchlists:',
    ...(watchlists.length ? watchlists.map((w) => `  - ${w}`) : ['  - none']),
    'required_tables:',
    ...(tables.length ? tables.map((t) => `  - ${t}`) : ['  - none']),
    'rules:',
    ...list.map((r) => `  - id: ${r.id}\n    name: "${String(r.name || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"\n    platform: ${r.platform}\n    tier: ${r.deployment_tier}\n    severity: ${r.severity}\n    source: ${r.path}`),
  ];

  const flag = disabled ? ' --disabled' : '';
  const tierFlag = tiers.length === 1 ? ` --tier ${tiers[0]}` : '';
  const cliLines = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    `# KestrelVault Rollout Script (${list.length} selected rules: ${sentinelRules.length} Sentinel, ${defenderRules.length} Defender XDR)`,
    `# Required Connectors: ${connectors.join(', ') || 'None'}`,
    `# Required Watchlists: ${watchlists.join(', ') || 'None'}`,
    '',
    'git clone --depth 1 https://github.com/joe-shenouda/kestrelvault.git',
    'cd kestrelvault',
    ...(sentinelRules.length ? [`python3 tools/compile_sentinel.py${tierFlag}${flag}`] : []),
    ...(defenderRules.length ? [`python3 tools/compile_defender_xdr.py${tierFlag}${flag}`] : []),
    ...(watchlists.length ? ['# Provision required watchlists first:', 'az deployment group create --resource-group "$AZ_RG" --template-file deploy/bicep/watchlists.bicep'] : []),
    ...(sentinelRules.length ? ['# Deploy compiled Sentinel ARM bundle:', 'az deployment group create --resource-group "$AZ_RG" --template-file deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json'] : []),
  ];

  const bicepLines = [
    '// KestrelVault Selected Rules Bicep Parameter Snippet',
    `param deploymentMode string = '${disabled ? 'audit_disabled' : 'enabled'}'`,
    `param selectedRuleIds array = [`,
    ...list.map((r) => `  '${r.id}'`),
    ']',
    `param requiredWatchlists array = [`,
    ...watchlists.map((w) => `  '${w}'`),
    ']',
  ];

  return {
    ruleCount: list.length,
    sentinelCount: sentinelRules.length,
    defenderCount: defenderRules.length,
    connectors,
    watchlists,
    tables,
    manifestYaml: yamlLines.join('\n') + '\n',
    rolloutScript: cliLines.join('\n') + '\n',
    bicepParams: bicepLines.join('\n') + '\n',
  };
}
