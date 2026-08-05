import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/shared/provider-capture.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const capture = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);
const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'));
const fleetSource = await readFile(new URL('../../cmd/aifw-demo/fleet.go', import.meta.url), 'utf8');
const desktopProxySource = await readFile(new URL('../../cmd/wcf-client/proxy.go', import.meta.url), 'utf8');

function backendBuiltins() {
  const block = fleetSource.match(/var builtinTools = \[\]MonitoredTool\{([\s\S]*?)\n\}/)?.[1] ?? '';
  return [...block.matchAll(/\{ID: "([^"]+)", Domain: "([^"]+)", Name: "([^"]+)"/g)]
    .map(([, id, domain, name]) => ({ id, domain, name }));
}

function goMapDomains(source, declaration) {
  const block = source.match(new RegExp(`var ${declaration} = map\\[string\\](?:bool|string)\\{([\\s\\S]*?)\\n\\}`))?.[1] ?? '';
  return new Set([...block.matchAll(/^\s*"([^"]+)":/gm)].map(([, domain]) => domain));
}

test('keeps the backend application catalog and capture contract in exact parity', () => {
  const backend = backendBuiltins().sort((left, right) => left.id.localeCompare(right.id));
  const contracts = capture.PROVIDER_CAPTURE_CONTRACTS
    .map(({ id, applicationDomain: domain, name }) => ({ id, domain, name }))
    .sort((left, right) => left.id.localeCompare(right.id));
  assert.deepEqual(contracts, backend);
});

test('ships browser coverage for every built-in application domain', () => {
  const matches = new Set(manifest.content_scripts.flatMap(script => script.matches ?? []));
  const permissions = new Set(manifest.host_permissions);
  for (const provider of capture.PROVIDER_CAPTURE_CONTRACTS) {
    const domain = provider.applicationDomain;
    assert.ok(matches.has(`https://${domain}/*`), `${provider.id} content-script coverage`);
    assert.ok(permissions.has(`https://${domain}/*`), `${provider.id} host permission`);
  }
});

test('ships host access for every declared protocol domain', () => {
  const permissions = new Set(manifest.host_permissions);
  for (const provider of capture.PROVIDER_CAPTURE_CONTRACTS) {
    for (const domain of provider.protocolDomains) {
      assert.ok(permissions.has(`https://${domain}/*`),
        `${provider.id} protocol host permission for ${domain}`);
    }
  }
});

test('ships host access for every declared connector domain', () => {
  const permissions = new Set(manifest.host_permissions);
  for (const provider of capture.PROVIDER_CAPTURE_CONTRACTS) {
    for (const domain of provider.connectorDomains ?? []) {
      assert.ok(permissions.has(`https://${domain}/*`),
        `${provider.id} connector host permission for ${domain}`);
    }
  }
});

test('routes every public protocol domain through the shared desktop client', () => {
  const routed = goMapDomains(desktopProxySource, 'aiHosts');
  const named = goMapDomains(desktopProxySource, 'aiProviders');
  for (const provider of capture.PROVIDER_CAPTURE_CONTRACTS) {
    for (const domain of provider.protocolDomains) {
      assert.ok(routed.has(domain), `${provider.id} desktop routing for ${domain}`);
      assert.ok(named.has(domain), `${provider.id} desktop provider name for ${domain}`);
    }
  }
});

test('keeps web qualification separate from public protocol coverage', () => {
  const ids = new Set();
  const domains = new Set();
  for (const provider of capture.PROVIDER_CAPTURE_CONTRACTS) {
    assert.equal(ids.has(provider.id), false, `duplicate provider id ${provider.id}`);
    assert.equal(domains.has(provider.applicationDomain), false,
      `duplicate application domain ${provider.applicationDomain}`);
    ids.add(provider.id);
    domains.add(provider.applicationDomain);
    assert.ok(provider.browserDomains.includes(provider.applicationDomain),
      `${provider.id} browser domains omit its application domain`);
    assert.ok(['fixture_verified', 'transport_pending'].includes(provider.browserQualification),
      `${provider.id} has an invalid web qualification`);
    if (provider.protocolDomains.length > 0)
      assert.ok(provider.protocols.length > 0, `${provider.id} has a protocol domain but no adapter`);
    if (provider.protocols.length > 0)
      assert.ok(provider.protocolDomains.length > 0, `${provider.id} has an adapter but no protocol domain`);
  }
});
