import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// Temporary development-tool exception; rationale and expiry are in SECURITY.md.
const advisory = 'https://github.com/advisories/GHSA-fc5q-39xc-vjpf';
const expires = Date.parse('2026-12-01T00:00:00Z');

export function auditFailures(report, lock, now = Date.now()) {
  if (report.auditReportVersion !== 2 || !report.vulnerabilities || report.error || !lock.packages) {
    throw new Error('Missing or unsupported npm audit/lockfile data');
  }
  const findings = report.vulnerabilities;
  const allowed = (name, seen = new Set()) => {
    const finding = findings[name];
    if (now >= expires || !Number.isFinite(now) || seen.has(name) || !finding || finding.severity !== 'high' ||
        !finding.nodes?.length || !finding.via?.length ||
        !finding.nodes.every(node => lock.packages[node]?.dev === true)) return false;
    const next = new Set([...seen, name]);
    return finding.via.every(via => {
      if (typeof via === 'string') return allowed(via, next);
      return name === 'picomatch' && via.url === advisory && via.dependency === 'picomatch' &&
        via.range === '<=4.0.7' && via.severity === 'high' &&
        finding.nodes.every(node => lock.packages[node].version === '4.0.7');
    });
  };
  return Object.entries(findings)
    .filter(([, finding]) => ['high', 'critical'].includes(finding.severity))
    .filter(([name]) => !allowed(name)).map(([name]) => name);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = spawnSync('npm', ['audit', '--json'], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    if (result.error || ![0, 1].includes(result.status)) throw result.error || new Error(result.stderr || 'npm audit failed');
    const report = JSON.parse(result.stdout);
    // Keep the full advisory output visible, including the accepted risk.
    console.log(JSON.stringify(report, null, 2));
    const failures = auditFailures(report, JSON.parse(readFileSync('package-lock.json', 'utf8')));
    if (failures.length) throw new Error(`Unaccepted high/critical findings: ${failures.join(', ')}`);
    if (Object.values(report.vulnerabilities).some(finding => ['high', 'critical'].includes(finding.severity))) {
      console.warn(`TEMPORARY DEV-ONLY EXCEPTION: ${advisory}; expires 2026-12-01 UTC. See SECURITY.md.`);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
