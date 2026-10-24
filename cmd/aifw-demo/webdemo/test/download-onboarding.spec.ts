import { expect, test, type BrowserContext, type Locator, type Page, type Route } from '@playwright/test';
import { join } from 'node:path';

const getStartedPath = join(process.cwd(), 'cmd/aifw-demo/webdemo/get-started.html');
const landingPath = join(process.cwd(), 'cmd/aifw-demo/webdemo/index.html');
const landingRUPath = join(process.cwd(), 'cmd/aifw-demo/webdemo/ru/index.html');

function publishedMetadata() {
  return {
    schema_version: 3,
    version: '1.2.3',
    release_date: '2026-07-13',
    channel: 'evaluation',
    checksums_url: '/downloads/checksums.txt?version=1.2.3',
    artifacts: [
      'wcf-client-windows-amd64.msi',
      'wcf-client-macos-universal',
      'wcf-client-linux-amd64',
      'wcf-client-linux-arm64',
      'wcf-client-linux-amd64.deb',
      'wcf-client-linux-arm64.deb',
      'wcf-client-linux-amd64.rpm',
      'wcf-client-linux-arm64.rpm',
      'wcf-sensor-chrome.zip',
    ].map(filename => ({
      filename,
      download_url: ({
        'wcf-client-windows-amd64.msi': '/downloads/wcf-client.msi?version=1.2.3',
        'wcf-client-macos-universal': '/downloads/wcf-client-macos?version=1.2.3',
        'wcf-client-linux-amd64': '/downloads/wcf-client-linux-amd64?version=1.2.3',
        'wcf-client-linux-arm64': '/downloads/wcf-client-linux-arm64?version=1.2.3',
        'wcf-client-linux-amd64.deb': '/downloads/wcf-client-linux-amd64.deb?version=1.2.3',
        'wcf-client-linux-arm64.deb': '/downloads/wcf-client-linux-arm64.deb?version=1.2.3',
        'wcf-client-linux-amd64.rpm': '/downloads/wcf-client-linux-amd64.rpm?version=1.2.3',
        'wcf-client-linux-arm64.rpm': '/downloads/wcf-client-linux-arm64.rpm?version=1.2.3',
        'wcf-sensor-chrome.zip': '/downloads/wcf-sensor-chrome.zip?version=1.2.3',
      } as Record<string, string>)[filename],
      sha256: 'a'.repeat(64),
      signing_state: filename.endsWith('.msi') ? 'authenticode_verified' : 'unsigned',
      native_validation_state: filename.endsWith('.msi')
        ? 'install_smoke_passed'
        : filename === 'wcf-client-linux-amd64.deb'
          ? 'install_smoke_passed'
          : filename.endsWith('.deb') || filename.endsWith('.rpm')
            ? 'package_smoke_passed'
            : filename.startsWith('wcf-client-linux-')
              ? 'build_smoke_passed'
              : 'not_run',
    })),
  };
}

function legacyPublishedMetadata() {
  const metadata = publishedMetadata();
  metadata.schema_version = 2;
  const legacyArtifacts = new Set([
    'wcf-client-windows-amd64.msi',
    'wcf-client-macos-universal',
    'wcf-client-linux-amd64',
    'wcf-client-linux-arm64',
    'wcf-sensor-chrome.zip',
  ]);
  metadata.artifacts = metadata.artifacts.filter(artifact => legacyArtifacts.has(artifact.filename));
  metadata.artifacts.forEach(artifact => {
    if (artifact.filename.startsWith('wcf-client-linux-')) artifact.native_validation_state = 'not_run';
  });
  return metadata;
}

function packagedMacOSPublishedMetadata() {
  const metadata = publishedMetadata();
  metadata.schema_version = 4;
  metadata.artifacts = metadata.artifacts.map(artifact => artifact.filename === 'wcf-client-macos-universal'
    ? {
      ...artifact,
      filename: 'wcf-client-macos-universal.pkg',
      signing_state: 'apple_notarized',
      native_validation_state: 'production_e2e_upgrade_passed',
    }
    : artifact);
  return metadata;
}

function stablePublishedMetadataWithoutMacOS() {
  const metadata = packagedMacOSPublishedMetadata();
  metadata.artifacts = metadata.artifacts.filter(
    artifact => artifact.filename !== 'wcf-client-macos-universal.pkg',
  );
  return metadata;
}

function adhocMacOSPublishedMetadata(nativeValidationState: 'native_alpha_smoke_passed' | 'native_alpha_smoke_failed') {
  const metadata = packagedMacOSPublishedMetadata();
  metadata.artifacts = metadata.artifacts.map(artifact => artifact.filename === 'wcf-client-macos-universal.pkg'
    ? {
      ...artifact,
      signing_state: 'adhoc',
      native_validation_state: nativeValidationState,
    }
    : artifact);
  return metadata;
}

async function mockLinuxClient(
  page: Page,
  {
    userAgent,
    platform,
    architecture,
    bitness,
  }: {
    userAgent: string;
    platform: string;
    architecture: string;
    bitness: string;
  },
) {
  await page.addInitScript(value => {
    Object.defineProperty(navigator, 'platform', {
      configurable: true,
      get: () => value.platform,
    });
    Object.defineProperty(navigator, 'userAgent', {
      configurable: true,
      get: () => value.userAgent,
    });
    Object.defineProperty(navigator, 'userAgentData', {
      configurable: true,
      get: () => ({
        platform: 'Linux',
        getHighEntropyValues: async () => ({
          architecture: value.architecture,
          bitness: value.bitness,
        }),
      }),
    });
  }, { userAgent, platform, architecture, bitness });
}

async function serveDownloadPage(page: Page, metadata: unknown = publishedMetadata()) {
  for (const path of ['assets/locale.js', 'locales/get-started.js']) {
    await page.route(`**/${path}`, route => route.fulfill({
      status: 200, contentType: 'text/javascript', path: join(process.cwd(), 'cmd/aifw-demo/webdemo', path),
    }));
  }
  await page.route(/\/get-started(?:\?.*)?$/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: getStartedPath,
  }));
  await page.route('**/join?source=download', route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    body: '<!doctype html><title>Join</title><h1>Join an organization</h1>',
  }));
  await page.route('**/api/downloads/metadata', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify(metadata),
  }));
}

async function servePublicLanding(page: Page) {
  await page.route(/\/$/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: landingPath,
  }));
  await page.route(/\/ru\/$/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: landingRUPath,
  }));
  await page.route(/\/ru\/get-started$/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: getStartedPath,
  }));
}

async function closeAuxiliaryPages(context: BrowserContext, primary: Page) {
  await Promise.all(context.pages().filter(page => page !== primary).map(page => page.close().catch(() => {})));
}

test.describe('download-to-organization handoff', () => {
  test('optional Windows EXE keeps published downloads usable and has a pinned checksum', async ({ page }) => {
    const metadata = stablePublishedMetadataWithoutMacOS();
    const exe = {
      filename: 'wcf-client-windows-amd64.exe',
      download_url: '/downloads/wcf-client-windows-amd64.exe?version=1.2.3',
      sha256: 'b'.repeat(64),
      signing_state: 'authenticode_verified',
      native_validation_state: 'upgrade_smoke_passed',
    };
    metadata.artifacts.push(exe);
    await serveDownloadPage(page, metadata);
    for (const lang of ['en', 'ru', 'es', 'ar']) {
      await page.goto(`/get-started?lang=${lang}`);
      await expect(page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]')).toHaveAttribute('data-release-bound', 'true');
      await page.locator('.dl-card').first().locator('summary').click();
      await expect(page.locator('[data-download-windows-exe]')).toBeVisible();
      await expect(page.locator('[data-download-windows-exe]')).toHaveAttribute('href', exe.download_url);
      await expect(page.locator('[data-windows-exe-checksum]')).toHaveText(exe.sha256);
    }
    exe.download_url = 'https://untrusted.example/wcf-client.exe?version=1.2.3';
    await serveDownloadPage(page, metadata);
    await page.reload();
    await expect(page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]')).toHaveAttribute('aria-disabled', 'true');
    await expect(page.locator('[data-windows-exe-option]')).toBeHidden();
    await expect(page.locator('[data-download-windows-exe]')).not.toHaveAttribute('href');
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());
    await page.reload();
    await expect(page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]')).toHaveAttribute('data-release-bound', 'true');
    await expect(page.locator('[data-windows-exe-option]')).toBeHidden();
  });

  test('platform installation details expose checksums and guidance through keyboard-accessible disclosures', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await serveDownloadPage(page, packagedMacOSPublishedMetadata());
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const lang of ['en', 'ru']) {
        await page.goto(`/get-started?lang=${lang}`);
        const windows = page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]');
        await expect(windows).toHaveAttribute('data-release-bound', 'true');
        const cards = page.locator('.dl-card');
        await expect(cards).toHaveCount(4);
        for (const card of await cards.all()) {
          const details = card.locator(':scope > details.dl-install-details');
          const summary = details.locator(':scope > summary');
          await expect(summary).toHaveText(lang === 'ru' ? 'Подробности установки' : 'Installation details');
          await expect(details).not.toHaveAttribute('open', '');
          expect(await card.innerText()).not.toMatch(/evaluation|qualification|attestation|SHA-256|оценочн|квалификац/i);
          await summary.focus();
          await page.keyboard.press('Enter');
          await expect(details).toHaveAttribute('open', '');
          await expect(summary).toBeFocused();
          await expect(details.locator('.dl-disclosure')).toBeVisible();
          await expect(details.locator('[data-release-checksum]')).toBeVisible();
          await expect(details.locator('[data-release-version]')).toHaveText('v1.2.3');
          await page.keyboard.press('Space');
          await expect(details).not.toHaveAttribute('open', '');
          await expect(summary).toBeFocused();
        }
        const details = cards.first().locator('details.dl-install-details');
        await details.locator('summary').click();
        await expect(details.locator('[data-release-filename]')).toHaveText('wcf-client-windows-amd64.msi');
        await expect(details.locator('[data-release-version]')).toHaveText('v1.2.3');
        await expect(details.locator('[data-release-checksum]')).toHaveText('a'.repeat(64));
        await details.getByRole('button', { name: lang === 'ru' ? 'Копировать SHA-256' : 'Copy SHA-256', exact: true }).click();
        expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('a'.repeat(64));
        const size = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
        expect(size.scroll).toBeLessThanOrEqual(size.client + 1);
      }
    }
    await page.evaluate(() => {
      Object.defineProperty(navigator.clipboard, 'writeText', {
        value: async () => { throw new Error('Clipboard permission denied'); },
      });
    });
    const details = page.locator('.dl-card').first().locator('details.dl-install-details');
    await details.getByRole('button', { name: 'Копировать SHA-256', exact: true }).click();
    await expect(details.getByRole('status')).toContainText('Не удалось скопировать');
    await expect(details.locator('[data-release-checksum]')).toBeVisible();
  });

  test('ad-hoc macOS alpha download requires a passing native qualification', async ({ page }) => {
    for (const current of [
      { state: 'native_alpha_smoke_passed' as const, enabled: true },
      { state: 'native_alpha_smoke_failed' as const, enabled: false },
    ]) {
      await serveDownloadPage(page, adhocMacOSPublishedMetadata(current.state));
      await page.goto('/get-started');
      const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
      if (current.enabled) {
        await expect(macOSLink).toHaveText('Download for macOS');
        await expect(macOSLink).toHaveAttribute('data-release-bound', 'true');
        await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos?version=1.2.3');
        await expect(macOSLink).not.toHaveAttribute('aria-disabled', 'true');
      } else {
        await expect(macOSLink).toHaveText('Unavailable in this release');
        await expect(macOSLink).not.toHaveAttribute('data-release-bound', 'true');
        await expect(macOSLink).not.toHaveAttribute('href', /.+/);
        await expect(macOSLink).toHaveAttribute('aria-disabled', 'true');
        await expect(page.locator('[data-platform-state="macos"]')).toContainText('did not complete local macOS qualification');
      }
    }
  });

  test('schema-v4 binds the macOS package and renders the dashboard-first lifecycle in both languages', async ({ page }) => {
    await serveDownloadPage(page, packagedMacOSPublishedMetadata());
    for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(viewport);
      for (const current of [
        {
          url: '/get-started?lang=en',
          linkName: 'Download for macOS',
          reqs: 'macOS 12, 13, 14, 15, or 26 · Intel or Apple silicon',
          setupTitle: 'Run the installer',
          joinText: 'Join Organization',
        },
        {
          url: '/get-started?lang=ru',
          linkName: 'Скачать для macOS',
          reqs: 'macOS 12, 13, 14, 15 или 26 · Intel или Apple silicon',
          setupTitle: 'Запустите установщик',
          joinText: 'Подключиться к организации',
        },
      ]) {
        await page.goto(current.url);
        const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
        const windowsLink = page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]');
        const windowsClass = await windowsLink.getAttribute('class');
        await expect(macOSLink).toHaveText(current.linkName);
        await expect(macOSLink).toHaveAttribute('data-release-bound', 'true');
        await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos?version=1.2.3');
        await expect(macOSLink).toHaveAttribute('target', '_blank');
        await expect(macOSLink).toHaveAttribute('rel', 'noopener');
        await expect(macOSLink).not.toHaveAttribute('aria-disabled', 'true');
        if (windowsClass) await expect(macOSLink).toHaveAttribute('class', windowsClass);

        const macOSMetadata = page.locator('[data-release-artifact="wcf-client-macos-universal.pkg"]');
        await expect(macOSMetadata.locator('[data-release-version]')).toHaveText('v1.2.3');
        await expect(macOSMetadata.locator('[data-release-filename]')).toHaveText('wcf-client-macos-universal.pkg');
        await expect(macOSMetadata.locator('[data-release-checksum]')).toHaveText('a'.repeat(64));
        await expect(page.locator('[data-i18n="dl.mac.reqs"]')).toHaveText(current.reqs);
        await expect(page.locator('[data-platform-state="macos"]')).toBeHidden();
        await expect(macOSMetadata.locator('xpath=..').locator('[data-release-signing]')).toBeHidden();
        await expect(macOSMetadata.locator('xpath=..').locator('[data-release-validation]')).toBeHidden();

        const macOSPanel = page.locator('#panel-macos');
        await expect(macOSPanel).toContainText(current.setupTitle);
        await expect(macOSPanel).toContainText('open ./wcf-client-macos-universal.pkg');
        await expect(macOSPanel).toContainText('/Library/Application Support/WebCook/WCF Client/bin/wcf-client');
        await expect(macOSPanel).toContainText(current.joinText);
        await expect(macOSPanel).not.toContainText('Verify and open the package');
        await expect(macOSPanel).not.toContainText('shasum -a 256 wcf-client-macos-universal.pkg');
        await expect(macOSPanel).not.toContainText('Finder Control-click > Open');
        await expect(macOSPanel).not.toContainText('Open Anyway');
        await expect(macOSPanel).not.toContainText('If macOS asks for manual approval');
        await expect(macOSPanel).not.toContainText('ad-hoc signed');
        await expect(macOSPanel).not.toContainText('native alpha smoke');
        await expect(macOSPanel).not.toContainText('--app-id');
        await expect(macOSPanel).not.toContainText('curl -fsSL');
      }
    }
  });

  test('the public landing reaches the translated downloads page and keeps the macOS CTA active on desktop and mobile', async ({ page }) => {
    await servePublicLanding(page);
    await serveDownloadPage(page, packagedMacOSPublishedMetadata());

    for (const current of [
      {
        startURL: '/',
        language: 'en',
        deploymentCTA: 'Deployment options',
        macOSCTA: 'Download for macOS',
        targetURL: /\/get-started$/,
      },
      {
        startURL: '/ru/',
        language: 'ru',
        deploymentCTA: 'Варианты развёртывания',
        macOSCTA: 'Скачать для macOS',
        targetURL: /\/ru\/get-started$/,
      },
    ]) {
      for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
        await page.setViewportSize(viewport);
        await page.goto(current.startURL);
        await page.evaluate(language => localStorage.setItem('wcf-lang', language), current.language);
        await Promise.all([
          page.waitForURL(current.targetURL),
          page.getByRole('link', { name: current.deploymentCTA }).click(),
        ]);

        await expect(page.locator('html')).toHaveAttribute('lang', current.language);
        const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
        await expect(macOSLink).toHaveText(current.macOSCTA);
        await expect(macOSLink).toHaveAttribute('data-release-bound', 'true');
        await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos?version=1.2.3');
        await expect(macOSLink).not.toHaveAttribute('aria-disabled', 'true');
        await expect(page.locator('[data-platform-state="macos"]')).toBeHidden();
      }
    }
  });

  test('the Linux card recommends the detected package and keeps alternate immutable downloads behind a disclosure', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux x86_64',
      architecture: 'x86',
      bitness: '64',
    });
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());

    await page.goto('/get-started');
    const recommended = page.locator('[data-linux-recommended-download]');
    await expect(recommended).toHaveAttribute('data-release-bound', 'true');
    await expect(recommended).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb?version=1.2.3');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('AMD64');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Debian / Ubuntu');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('.deb');
    await expect(page.locator('[data-linux-other-downloads]')).not.toHaveAttribute('open', '');
    await page.locator('[data-linux-other-toggle]').click();
    await expect(page.locator('[data-linux-other-downloads]')).toHaveAttribute('open', '');
    await expect(page.getByRole('link', { name: 'Download AMD64 .rpm' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Download AMD64 standalone binary' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Download ARM64 .deb' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Download ARM64 .rpm' })).toBeVisible();
    const details = page.locator('.dl-card--linux > .dl-install-details');
    await details.locator(':scope > summary').click();
    await expect(details.locator('[data-i18n="dl.linux.permissions"]')).toContainText('architecture-specific, not universal');
    await expect(details.locator('[data-release-filename]')).toHaveText('wcf-client-linux-amd64.deb');
  });

  test('Linux recommendation switches to ARM64 rpm when the client looks like Fedora on aarch64', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Fedora; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux arm64',
      architecture: 'arm',
      bitness: '64',
    });
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());

    await page.goto('/get-started');
    await expect(page.locator('[data-linux-recommended-download]')).toHaveAttribute(
      'href',
      '/downloads/wcf-client-linux-arm64.rpm?version=1.2.3',
    );
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('ARM64');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Fedora / RHEL');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('.rpm');
  });

  test('AMD64 recommendation fails closed when release metadata omits AMD64 artifacts', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux x86_64',
      architecture: 'x86',
      bitness: '64',
    });
    const metadata = stablePublishedMetadataWithoutMacOS();
    metadata.artifacts = metadata.artifacts.filter(artifact => !artifact.filename.startsWith('wcf-client-linux-amd64'));
    await serveDownloadPage(page, metadata);

    await page.goto('/get-started');
    // Both Linux architectures are required by the release schema. Await the
    // real loader's rejection instead of racing it with a manual DOM override.
    await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
    const recommended = page.locator('[data-linux-recommended-download]');
    await expect(recommended).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb');
    await expect(recommended).toHaveAttribute('aria-disabled', 'true');
    await expect(recommended).not.toHaveAttribute('data-release-bound', 'true');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Linux release metadata is still unavailable.');

    // Keep the selector's no-cross-architecture contract covered without
    // bypassing metadata validation or mutating the hydrated page.
    const selected = await page.evaluate(artifacts => {
      const target = window as typeof window & {
        selectLinuxArtifact: (artifacts: Map<string, unknown>, arch: string, family: string) => string;
      };
      return target.selectLinuxArtifact(new Map(artifacts.map(artifact => [artifact.filename, artifact])), 'amd64', 'deb');
    }, metadata.artifacts);
    expect(selected).toBe('');
  });

  test('ARM64 recommendation fails closed when release metadata omits ARM64 artifacts', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Fedora; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux arm64',
      architecture: 'arm',
      bitness: '64',
    });
    const metadata = stablePublishedMetadataWithoutMacOS();
    metadata.artifacts = metadata.artifacts.filter(artifact => !artifact.filename.startsWith('wcf-client-linux-arm64'));
    await serveDownloadPage(page, metadata);

    await page.goto('/get-started');
    await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
    const recommended = page.locator('[data-linux-recommended-download]');
    // Failed metadata hydration retains the inert initial URL on every client.
    await expect(recommended).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb');
    await expect(recommended).toHaveAttribute('aria-disabled', 'true');
    await expect(recommended).not.toHaveAttribute('data-release-bound', 'true');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Linux release metadata is still unavailable.');

    const selected = await page.evaluate(artifacts => {
      const target = window as typeof window & {
        selectLinuxArtifact: (artifacts: Map<string, unknown>, arch: string, family: string) => string;
      };
      return target.selectLinuxArtifact(new Map(artifacts.map(artifact => [artifact.filename, artifact])), 'arm64', 'rpm');
    }, metadata.artifacts);
    expect(selected).toBe('');
  });

  test('release provenance stays machine-readable while human setup guidance remains focused', async ({ page }) => {
    await serveDownloadPage(page, legacyPublishedMetadata());
    await page.goto('/get-started');

    const windowsMetadata = page.locator('[data-release-artifact="wcf-client-windows-amd64.msi"]');
    await expect(windowsMetadata).toBeHidden();
    await expect(windowsMetadata.locator('[data-release-version]')).toHaveText('v1.2.3');
    await expect(windowsMetadata.locator('[data-release-checksum]')).toHaveText('a'.repeat(64));
    await expect(page.locator('[data-i18n="dl.win.permissions"]')).toBeHidden();
    await expect(page.locator('[data-i18n="dl.linux.raw.warning"]')).toBeHidden();
    await expect(page.locator('[data-i18n="dl.linux.raw.warning"]')).toContainText('manual, local-proxy-only');
    await expect(page.locator('[data-release-artifact="wcf-client-linux-amd64"]')
      .locator('xpath=..').locator('[data-release-signing]')).toContainText('unsigned');
    await expect(page.locator('[data-release-artifact="wcf-client-linux-amd64"]')
      .locator('xpath=..').locator('[data-release-validation]')).toContainText('not run');
    const machineMetadata = await page.locator('#releaseMachineMetadata').textContent()
      .then(value => JSON.parse(value || '{}'));
    expect(machineMetadata).toMatchObject({
      '@type': 'SoftwareApplication',
      softwareVersion: '1.2.3',
      datePublished: '2026-07-13',
      releaseStatus: 'evaluation',
      checksumFile: '/downloads/checksums.txt?version=1.2.3',
    });
    expect(machineMetadata.distribution).toEqual(expect.arrayContaining([
      expect.objectContaining({
        '@type': 'DataDownload',
        name: 'wcf-client-windows-amd64.msi',
        contentUrl: '/downloads/wcf-client.msi?version=1.2.3',
        sha256: 'a'.repeat(64),
        signingState: 'authenticode_verified',
        nativeValidationState: 'install_smoke_passed',
      }),
    ]));
    expect(machineMetadata.distribution.find(
      (artifact: { name?: string }) => artifact.name === 'wcf-client-windows-amd64.msi',
    ).installationGuidance).toContain('Administrator approval');

    await page.getByRole('button', { name: 'Linux' }).click();
    const linuxPanel = page.locator('#panel-linux');
    await expect(linuxPanel).toBeVisible();
    await expect(linuxPanel).toContainText('Native packages are recommended');
    await expect(linuxPanel).toContainText('sudo apt install ./wcf-client-linux-amd64.deb');
    await expect(linuxPanel).toContainText('Choose Join Organization at http://localhost:8401');
    await expect(linuxPanel).not.toContainText('--app-id');
    await expect(linuxPanel).toContainText('manual, local-proxy-only evaluation');
  });

  test('setup modes and the account handoff follow the heading while comparison content is absent', async ({ page }) => {
    await serveDownloadPage(page);
    await page.goto('/get-started');

    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Bring AI traffic under control.');
    const directSections = await page.locator('main > section').evaluateAll(sections => sections.map(section => ({
      className: section.className,
      id: section.id,
      text: section.textContent?.replace(/\s+/g, ' ').trim().slice(0, 80),
    })));
    expect(directSections.slice(0, 3).map(section => [section.className, section.id])).toEqual([
      ['hero', ''],
      ['section section--band section--modes', ''],
      ['account-callout', 'create-account'],
    ]);
    await expect(page.getByRole('heading', { name: 'Individual vs Organization' })).toHaveCount(0);
    await expect(page.getByLabel('Setup sequence')).toBeVisible();
  });

  test('unsafe metadata leaves downloads unbound and blocks navigation', async ({ page, context }) => {
    const metadata = publishedMetadata();
    metadata.artifacts[0].download_url = 'https://attacker.example/wcf-client.msi?version=1.2.3';
    await serveDownloadPage(page, metadata);
    let downloadRequests = 0;
    await context.route('**/downloads/wcf-client.msi*', route => {
      downloadRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/test-artifact.msi' } });
    });

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
    await expect(link).toHaveAttribute('aria-disabled', 'true');
    await expect(link).toHaveAttribute('href', '/downloads/wcf-client.msi');
    // aria-disabled intentionally leaves the anchor keyboard-focusable so the
    // page can announce why the verified download is unavailable. Playwright
    // treats that ARIA state like a native disabled control, so dispatch the
    // browser event directly to exercise the page's fail-closed handler.
    await link.evaluate(element => element.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })));

    await expect(page.locator('#downloadInitiationStatus')).toHaveAttribute('role', 'alert');
    expect(downloadRequests).toBe(0);
  });

  test('a malicious Linux package URL leaves all nine downloads unbound', async ({ page, context }) => {
    const metadata = publishedMetadata();
    const linuxPackage = metadata.artifacts.find(artifact => artifact.filename === 'wcf-client-linux-amd64.deb');
    if (!linuxPackage) throw new Error('Linux fixture is missing');
    linuxPackage.download_url = 'https://attacker.example/wcf-client-linux-amd64.deb?version=1.2.3';
    await serveDownloadPage(page, metadata);
    let downloadRequests = 0;
    await context.route('**/downloads/wcf-client-linux-amd64.deb*', route => {
      downloadRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/test-artifact.deb' } });
    });

    await page.goto('/get-started');
    const links = page.locator('[data-download-artifact]');
    await page.locator('[data-linux-other-toggle]').click();
    const linuxLink = page.getByRole('link', { name: 'Download AMD64 .deb' });
    await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
    await expect.poll(() => links.evaluateAll(elements => elements.map(element => ({
      bound: element.hasAttribute('data-release-bound'),
      disabled: element.getAttribute('aria-disabled'),
    })))).toEqual(Array.from({ length: 9 }, () => ({ bound: false, disabled: 'true' })));
    await expect(linuxLink).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb');
    await linuxLink.evaluate(element => element.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })));
    await expect(page.locator('#downloadInitiationStatus')).toHaveAttribute('role', 'alert');
    expect(downloadRequests).toBe(0);
  });

  test('missing Linux artifact metadata fails closed for every download', async ({ page }) => {
    const metadata = publishedMetadata();
    metadata.artifacts = metadata.artifacts.filter(artifact => artifact.filename !== 'wcf-client-linux-arm64.rpm');
    await serveDownloadPage(page, metadata);

    await page.goto('/get-started');
    const links = page.locator('[data-download-artifact]');
    await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
    await expect.poll(() => links.evaluateAll(elements => elements.map(element => ({
      bound: element.hasAttribute('data-release-bound'),
      disabled: element.getAttribute('aria-disabled'),
    })))).toEqual(Array.from({ length: 9 }, () => ({ bound: false, disabled: 'true' })));
    await page.locator('[data-linux-other-toggle]').click();
    await expect(page.getByRole('link', { name: 'Download ARM64 .rpm' })).toHaveAttribute(
      'href',
      '/downloads/wcf-client-linux-arm64.rpm',
    );
  });

  test('a rejected artifact request remains on Downloads with an announced retry state', async ({ page, context }) => {
    await serveDownloadPage(page);
    let headRequests = 0;
    await context.route('**/downloads/wcf-client.msi?version=1.2.3', async route => {
      if (route.request().method() === 'HEAD') headRequests++;
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'downloads are unavailable' }),
      });
    });

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await expect(link).toHaveAttribute('data-release-bound', 'true');
    await link.click();

    await expect.poll(() => headRequests).toBe(1);
    await expect(page).toHaveURL(/\/get-started$/);
    await expect(page.locator('#downloadInitiationStatus')).toHaveAttribute('role', 'alert');
    await expect(page.locator('#downloadInitiationStatus')).toContainText('could not be started');
    await expect(link).toBeFocused();
    await closeAuxiliaryPages(context, page);
  });

  test('a generic successful HTML response is not mistaken for an artifact', async ({ page, context }) => {
    await serveDownloadPage(page);
    await context.route('**/downloads/wcf-client.msi?version=1.2.3', route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: '<!doctype html><title>Upstream error</title>',
    }));

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await expect(link).toHaveAttribute('data-release-bound', 'true');
    await link.click();

    await expect(page).toHaveURL(/\/get-started$/);
    await expect(page.locator('#downloadInitiationStatus')).toContainText('could not be started');
    await expect(link).toBeFocused();
    await closeAuxiliaryPages(context, page);
  });

  test('only an accepted artifact redirect advances to organization setup', async ({ page, context }) => {
    await serveDownloadPage(page);
    let headRequests = 0;
    let artifactRequests = 0;
    await context.route('**/downloads/wcf-client.msi?version=1.2.3', async route => {
      if (route.request().method() === 'HEAD') {
        headRequests++;
        return route.fulfill({ status: 302, headers: { Location: '/test-artifact.msi' } });
      }
      artifactRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/test-artifact.msi' } });
    });
    await context.route('**/test-artifact.msi', route => route.fulfill({
      status: 204,
      contentType: 'application/octet-stream',
      body: '',
    }));

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await expect(link).toHaveAttribute('data-release-bound', 'true');
    await link.click();

    await expect(page).toHaveURL(/\/join\?source=download$/);
    await expect(page.getByRole('heading', { name: 'Join an organization' })).toBeVisible();
    expect(headRequests).toBe(1);
    await expect.poll(() => artifactRequests).toBe(1);
    await closeAuxiliaryPages(context, page);
  });

  test('an accepted immutable Linux package advances to organization setup', async ({ page, context }) => {
    await serveDownloadPage(page);
    let headRequests = 0;
    let artifactRequests = 0;
    await context.route('**/downloads/wcf-client-linux-amd64.deb?version=1.2.3', async route => {
      if (route.request().method() === 'HEAD') {
        headRequests++;
        return route.fulfill({ status: 302, headers: { Location: '/test-artifact.deb' } });
      }
      artifactRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/test-artifact.deb' } });
    });
    await context.route('**/test-artifact.deb', route => route.fulfill({
      status: 204,
      contentType: 'application/octet-stream',
      body: '',
    }));

    await page.goto('/get-started');
    await page.locator('[data-linux-other-toggle]').click();
    const link = page.getByRole('link', { name: 'Download AMD64 .deb' });
    await expect(link).toHaveAttribute('data-release-bound', 'true');
    await expect(link).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb?version=1.2.3');
    await link.click();

    await expect(page).toHaveURL(/\/join\?source=download$/);
    await expect(page.getByRole('heading', { name: 'Join an organization' })).toBeVisible();
    expect(headRequests).toBe(1);
    await expect.poll(() => artifactRequests).toBe(1);
    await closeAuxiliaryPages(context, page);
  });

  test('every enabled download CTA stays bound to an accepted immutable artifact response', async ({ page, context }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux x86_64',
      architecture: 'x86',
      bitness: '64',
    });
    await serveDownloadPage(page, packagedMacOSPublishedMetadata());

    const routeToArtifact = new Map<string, string>([
      ['/downloads/wcf-client.msi?version=1.2.3', '/artifacts/wcf-client-windows-amd64.msi'],
      ['/downloads/wcf-client-macos?version=1.2.3', '/artifacts/wcf-client-macos-universal.pkg'],
      ['/downloads/wcf-sensor-chrome.zip?version=1.2.3', '/artifacts/wcf-sensor-chrome.zip'],
      ['/downloads/wcf-client-linux-amd64.deb?version=1.2.3', '/artifacts/wcf-client-linux-amd64.deb'],
      ['/downloads/wcf-client-linux-amd64.rpm?version=1.2.3', '/artifacts/wcf-client-linux-amd64.rpm'],
      ['/downloads/wcf-client-linux-amd64?version=1.2.3', '/artifacts/wcf-client-linux-amd64'],
      ['/downloads/wcf-client-linux-arm64.deb?version=1.2.3', '/artifacts/wcf-client-linux-arm64.deb'],
      ['/downloads/wcf-client-linux-arm64.rpm?version=1.2.3', '/artifacts/wcf-client-linux-arm64.rpm'],
      ['/downloads/wcf-client-linux-arm64?version=1.2.3', '/artifacts/wcf-client-linux-arm64'],
    ]);
    const headRequests = new Map<string, number>();
    const getRequests = new Map<string, number>();
    await context.route('**/downloads/**', async route => {
      const request = route.request();
      const key = new URL(request.url()).pathname + new URL(request.url()).search;
      const artifact = routeToArtifact.get(key);
      if (!artifact) throw new Error(`unexpected download route: ${key}`);
      if (request.method() === 'HEAD') {
        headRequests.set(key, (headRequests.get(key) || 0) + 1);
        return route.fulfill({ status: 302, headers: { Location: artifact } });
      }
      getRequests.set(key, (getRequests.get(key) || 0) + 1);
      return route.fulfill({ status: 302, headers: { Location: artifact } });
    });
    await context.route('**/artifacts/**', route => route.fulfill({
      status: 204,
      contentType: 'application/octet-stream',
      body: '',
    }));

    const ctas: Array<{
      expectedRoute: string;
      locate: () => Locator;
      prepare?: () => Promise<void>;
    }> = [
      {
        expectedRoute: '/downloads/wcf-client.msi?version=1.2.3',
        locate: () => page.getByRole('link', { name: 'Download for Windows' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-macos?version=1.2.3',
        locate: () => page.getByRole('link', { name: 'Download for macOS' }),
      },
      {
        expectedRoute: '/downloads/wcf-sensor-chrome.zip?version=1.2.3',
        locate: () => page.getByRole('link', { name: 'Download for Chrome / Edge' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-amd64.deb?version=1.2.3',
        locate: () => page.locator('[data-linux-recommended-download]'),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-amd64.deb?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download AMD64 .deb' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-amd64.rpm?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download AMD64 .rpm' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-amd64?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download AMD64 standalone binary' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-arm64.deb?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download ARM64 .deb' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-arm64.rpm?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download ARM64 .rpm' }),
      },
      {
        expectedRoute: '/downloads/wcf-client-linux-arm64?version=1.2.3',
        prepare: async () => {
          await page.locator('[data-linux-other-toggle]').click();
        },
        locate: () => page.getByRole('link', { name: 'Download ARM64 standalone binary' }),
      },
    ];

    for (const cta of ctas) {
      await page.goto('/get-started');
      if (cta.prepare) await cta.prepare();
      const link = cta.locate();
      await expect(link).toHaveAttribute('data-release-bound', 'true');
      await expect(link).toHaveAttribute('href', cta.expectedRoute);
      const previousHeads = headRequests.get(cta.expectedRoute) || 0;
      const previousGets = getRequests.get(cta.expectedRoute) || 0;
      await link.click();
      await expect(page).toHaveURL(/\/join\?source=download$/);
      await expect(page.getByRole('heading', { name: 'Join an organization' })).toBeVisible();
      await expect.poll(() => headRequests.get(cta.expectedRoute) || 0).toBe(previousHeads + 1);
      await expect.poll(() => getRequests.get(cta.expectedRoute) || 0).toBe(previousGets + 1);
      await closeAuxiliaryPages(context, page);
    }
  });
});

for (const locale of [
  { lang: 'es', prefix: '/es', heading: 'Descargar para Windows', retry: 'Reintentar', validationCA: 'todo el dispositivo', ca: 'todos los usuarios', routing: 'usuario' },
  { lang: 'ar', prefix: '/ar', heading: 'تنزيل لنظام Windows', retry: 'إعادة المحاولة', validationCA: 'جميع مستخدمي', ca: 'جميع مستخدمي', routing: 'المستخدم' },
]) {
  for (const width of [1440, 390]) {
    test(`localized Downloads ${locale.lang} at ${width} keeps release trust and handoff contracts`, async ({ page, context }) => {
      await page.setViewportSize({ width, height: 900 });
      const metadata = stablePublishedMetadataWithoutMacOS();
      metadata.artifacts.find(artifact => artifact.filename.endsWith('.msi'))!.native_validation_state = 'upgrade_smoke_passed';
      await serveDownloadPage(page, metadata);
      await page.addInitScript(() => localStorage.setItem('wcf-lang', 'ru'));
      await page.goto(locale.prefix + '/get-started?lang=ru');
      await expect(page.locator('html')).toHaveAttribute('lang', locale.lang);
      await expect(page.locator('html')).toHaveAttribute('dir', locale.lang === 'ar' ? 'rtl' : 'ltr');
      await expect(page.locator('.lang-switch')).toHaveCount(0);
      const windows = page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]');
      await expect(windows).toHaveText(locale.heading);
      await expect(windows).toHaveAttribute('data-release-bound', 'true');
      await expect(windows).toHaveAttribute('href', '/downloads/wcf-client.msi?version=1.2.3');
      await expect(page.locator('[data-i18n="dl.win.permissions"]')).toContainText(locale.ca);
      await expect(page.locator('[data-i18n="dl.win.permissions"]')).toContainText(locale.routing);
      const windowsCard = windows.locator('..');
      await expect(windowsCard.locator('[data-release-validation]')).toContainText(locale.validationCA);
      await expect(page.locator('[data-i18n="acct.cta"]')).toHaveAttribute('href', locale.prefix + '/login?signup=1');
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.route('**/downloads/wcf-client.msi?version=1.2.3', route => route.fulfill({
        status: 200, contentType: 'application/x-msi', headers: { 'Content-Disposition': 'attachment; filename="fixture.msi"' }, body: 'fixture',
      }));
      await windows.click();
      await expect(page).toHaveURL(new RegExp(locale.prefix + '/join\\?source=download$'));
      await closeAuxiliaryPages(context, page);
    });
  }
}

for (const locale of [
  {
    lang: 'en',
    prefix: '',
    checking: 'Checking...',
    signing: 'Checking signing attestation...',
    distribution: 'Checking distribution attestation...',
    validation: 'Checking native validation record...',
    unavailable: 'Unavailable',
    retry: 'Retry',
    signingError: 'Signing: no attestation is published for this artifact.',
    validationError: 'Native validation: no result is published for this release.',
    installValidation: 'native package installation',
  },
  {
    lang: 'ru',
    prefix: '/ru',
    checking: 'Проверяем...',
    signing: 'Проверяем подтверждение подписи...',
    distribution: 'Проверяем подтверждение распространения...',
    validation: 'Проверяем запись нативной проверки...',
    unavailable: 'Недоступно',
    retry: 'Повторить',
    signingError: 'Подпись: для этого артефакта подтверждение не опубликовано.',
    validationError: 'Нативная проверка: для этого релиза результат не опубликован.',
    installValidation: 'нативная установка пакета',
  },
  {
    lang: 'es',
    prefix: '/es',
    checking: 'Comprobando…',
    signing: 'Comprobando la certificación de la firma…',
    distribution: 'Comprobando la certificación de la distribución…',
    validation: 'Comprobando el registro de pruebas en el sistema de destino…',
    unavailable: 'No disponible',
    retry: 'Reintentar',
    signingError: 'Firma: no se ha publicado una certificación para este archivo.',
    validationError: 'Validación nativa: no hay un resultado publicado para esta versión.',
    installValidation: 'instalación nativa del paquete',
  },
  {
    lang: 'ar',
    prefix: '/ar',
    checking: 'جارٍ التحقق…',
    signing: 'جارٍ التحقق من إثبات التوقيع…',
    distribution: 'جارٍ التحقق من إثبات التوزيع…',
    validation: 'جارٍ التحقق من سجل الاختبارات على النظام المستهدف…',
    unavailable: 'غير متاح',
    retry: 'إعادة المحاولة',
    signingError: 'التوقيع: لم تُنشر شهادة تحقق لهذا الملف.',
    validationError: 'التحقق الأصلي: لم تُنشر نتيجة لهذا الإصدار.',
    installValidation: 'التثبيت الأصلي للحزمة',
  },
]) {
  for (const outcome of ['success', 'error']) {
    test(`localized metadata loading ${locale.lang} settles to ${outcome}`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width: locale.lang === 'ar' ? 390 : 1440, height: 900 });
      const pageErrors: string[] = [];
      page.on('pageerror', error => pageErrors.push(error.message));
      await serveDownloadPage(page, packagedMacOSPublishedMetadata());
      let releaseMetadata!: () => void;
      const responseGate = new Promise<void>(resolve => { releaseMetadata = resolve; });
      let metadataRequested = false;
      await page.route('**/api/downloads/metadata', async route => {
        metadataRequested = true;
        await responseGate;
        await route.fulfill(outcome === 'success'
          ? { status: 200, contentType: 'application/json', body: JSON.stringify(packagedMacOSPublishedMetadata()) }
          : { status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'unavailable' }) });
      });
      const metadataResponse = page.waitForResponse('**/api/downloads/metadata');
      try {
        await page.goto(locale.prefix + '/get-started');
        await expect.poll(() => metadataRequested).toBe(true);
        await expect(page.locator('html')).toHaveAttribute('lang', locale.lang);
        await expect(page.locator('html')).toHaveAttribute('dir', locale.lang === 'ar' ? 'rtl' : 'ltr');
        await page.locator('[data-linux-other-toggle]').click();
        for (const summary of await page.locator('.dl-install-details > summary').all()) await summary.click();
        const values = page.locator('[data-release-filename], [data-release-version], [data-release-date], [data-release-checksum]');
        await expect(values).toHaveText(Array(36).fill(locale.checking));
        const windows = page.locator('[data-download-artifact="wcf-client-windows-amd64.msi"]');
        const windowsCard = windows.locator('..');
        const extensionCard = page.locator('[data-download-artifact="wcf-sensor-chrome.zip"]').locator('..');
        await expect(page.locator('[data-release-signing]')).toHaveText([
          locale.signing, locale.signing, locale.distribution, ...Array(6).fill(locale.signing),
        ]);
        await expect(page.locator('[data-release-validation]')).toHaveText(Array(9).fill(locale.validation));
        await expect(windowsCard.locator('[data-release-signing]')).toBeVisible();
        await expect(extensionCard.locator('[data-release-signing]')).toBeVisible();
        await expect(windows).toHaveAttribute('aria-disabled', 'true');
        await expect(windows).not.toHaveAttribute('data-release-bound', 'true');
        for (const button of await page.locator('[data-copy-checksum]').all()) await expect(button).toBeDisabled();
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        await windowsCard.screenshot({ path: testInfo.outputPath('pending-download-details.png') });
        if (locale.lang === 'es') {
          await expect(page.locator('[data-i18n="setup.mac.3.desc"]')).toContainText('la aplicación de la política está lista');
        }
        releaseMetadata();
        if (outcome === 'success') {
          await expect(windows).toHaveAttribute('data-release-bound', 'true');
          await expect(windows).toHaveAttribute('href', '/downloads/wcf-client.msi?version=1.2.3');
          await expect(windows).not.toHaveAttribute('aria-disabled', 'true');
          await expect(windowsCard.locator('[data-release-signing]')).toContainText('Authenticode');
          await expect(windowsCard.locator('[data-release-validation]')).toContainText(locale.installValidation);
          await expect(windowsCard.locator('[data-release-checksum]')).toHaveText('a'.repeat(64));
          await expect(windowsCard.locator('[data-copy-checksum]')).toBeEnabled();
          await expect(page.locator('#releaseMetadataRetry')).toBeHidden();
        } else {
          await expect(page.locator('#releaseMetadataStatus')).toHaveClass(/error/);
          await expect(values).toHaveText(Array(36).fill(locale.unavailable));
          await expect(page.locator('[data-release-signing]')).toHaveText(Array(9).fill(locale.signingError));
          await expect(page.locator('[data-release-validation]')).toHaveText(Array(9).fill(locale.validationError));
          await expect(windows).toHaveAttribute('aria-disabled', 'true');
          await expect(windows).not.toHaveAttribute('data-release-bound', 'true');
          for (const button of await page.locator('[data-copy-checksum]').all()) await expect(button).toBeDisabled();
          await expect(page.locator('#releaseMetadataRetry')).toBeVisible();
          await expect(page.locator('#releaseMetadataRetry')).toHaveText(locale.retry);
        }
        await expect(values.filter({ hasText: locale.checking })).toHaveCount(0);
        await expect(page.locator('[data-release-signing]').filter({ hasText: locale.signing })).toHaveCount(0);
        await expect(page.locator('[data-release-signing]').filter({ hasText: locale.distribution })).toHaveCount(0);
        await expect(page.locator('[data-release-validation]').filter({ hasText: locale.validation })).toHaveCount(0);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        expect(pageErrors).toEqual([]);
      } finally {
        releaseMetadata();
        if (metadataRequested) await metadataResponse;
      }
    });
  }
}
