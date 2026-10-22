import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const app = readFileSync(new URL('../app.html', import.meta.url), 'utf8');
const onboarding = readFileSync(new URL('../onboarding.html', import.meta.url), 'utf8');

test('authenticated web surfaces share the guarded unauthorized redirect', () => {
  expect(app).toContain("needsProviderSignOut, redirectAfterUnauthorized } from '/static/auth-session.js?v=1'");
  expect(app).toContain('if (res.status === 401 && !PUBLIC_DEMO) {\n    redirectAfterUnauthorized();\n  }');
  expect(onboarding).toContain("import { redirectAfterUnauthorized, localizeAuthenticatedTarget } from '/static/auth-session.js?v=1'");
  expect(onboarding).not.toContain('function redirectAfterUnauthorized()');
});
