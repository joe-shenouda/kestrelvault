import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  filterRules,
  buildHeatmapData,
  computePurpleScorecard,
  computeConnectorReadiness,
  generateFilteredNavigatorLayer,
  generateDeploymentBundle,
} from '../docs/explorer.js';

const catalog = JSON.parse(fs.readFileSync(path.resolve('docs/catalog.json'), 'utf8'));
const rules = catalog.rules;

test('catalog loads 510 rules and filters by tier + technique', () => {
  assert.equal(rules.length, 510);
  const core = filterRules(rules, { tier: 'core' });
  assert.equal(core.length, 87);
  const byTech = filterRules(rules, { technique: 'T1078.004' });
  assert.ok(byTech.length >= 20);
  assert.ok(byTech.every((r) => r.techniques.includes('T1078.004')));
});

test('buildHeatmapData covers all 6 KestrelVault tactic pillars', () => {
  const hm = buildHeatmapData(rules);
  assert.equal(hm.length, 6);
  for (const col of hm) {
    assert.ok(col.ruleCount >= 50, `Expected >=50 rules for ${col.tactic}`);
    assert.ok(col.techniqueCount >= 10, `Expected >=10 techniques for ${col.tactic}`);
  }
});

test('computePurpleScorecard computes readiness scores across all 6 tactics', () => {
  const sc = computePurpleScorecard(rules);
  assert.equal(sc.length, 6);
  for (const row of sc) {
    assert.equal(row.total, row.core + row.standard + row.tuning);
    assert.ok(row.readinessScore >= 50 && row.readinessScore <= 100);
  }
});

test('computeConnectorReadiness scales monotonically with enabled connectors', () => {
  const none = computeConnectorReadiness(rules, []);
  const allConns = [...new Set(rules.flatMap((r) => r.required_data_connectors || []))];
  const full = computeConnectorReadiness(rules, allConns);
  assert.equal(full.readyRules, 510);
  assert.equal(full.ruleCoveragePct, 100);
  assert.ok(full.readyRules > none.readyRules);
});

test('generateFilteredNavigatorLayer emits valid ATT&CK Navigator v4.5 layer', () => {
  const core = filterRules(rules, { tier: 'core' });
  const layer = generateFilteredNavigatorLayer(core, 'Core Pack');
  assert.equal(layer.versions.layer, '4.5');
  assert.equal(layer.domain, 'enterprise-attack');
  assert.ok(layer.techniques.length >= 30);
});

test('generateDeploymentBundle produces rollout script, YAML manifest, and Bicep params', () => {
  const core = filterRules(rules, { tier: 'core' });
  const bundle = generateDeploymentBundle(core, { disabled: true });
  assert.equal(bundle.ruleCount, 87);
  assert.match(bundle.rolloutScript, /compile_sentinel\.py --tier core --disabled/);
  assert.match(bundle.rolloutScript, /compile_defender_xdr\.py --tier core --disabled/);
  assert.match(bundle.manifestYaml, /audit_mode_disabled: true/);
  assert.match(bundle.bicepParams, /param selectedRuleIds array/);
  assert.ok(bundle.connectors.length >= 3);
});
