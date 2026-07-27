import { expect, test, type BrowserContext, type Locator, type Page, type Route } from '@playwright/test';
import { join } from 'node:path';

const getStartedPath = join(process.cwd(), 'cmd/aifw-demo/webdemo/get-started.html');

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

async function closeAuxiliaryPages(context: BrowserContext, primary: Page) {
  await Promise.all(context.pages().filter(page => page !== primary).map(page => page.close().catch(() => {})));
}

test.describe('download-to-organization handoff', () => {
  test('a schema-v3 release keeps stable downloads bound while an unsigned macOS fallback stays disabled', async ({ page }) => {
    await serveDownloadPage(page);

    await page.goto('/get-started');
    const links = page.locator('[data-download-artifact]');
    await expect(links).toHaveCount(9);
    await expect.poll(() => links.evaluateAll(elements => elements.map(element => ({
      bound: element.getAttribute('data-release-bound'),
      disabled: element.getAttribute('aria-disabled'),
    })))).toEqual([
      { bound: 'true', disabled: null },
      { bound: null, disabled: 'true' },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
      { bound: 'true', disabled: null },
    ]);
    await page.locator('[data-linux-other-toggle]').click();
    await expect(page.getByRole('link', { name: 'Download AMD64 .deb' })).toHaveAttribute(
      'href',
      '/downloads/wcf-client-linux-amd64.deb?version=1.2.3',
    );
    const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
    await expect(macOSLink).toHaveAttribute('data-download-artifact', 'wcf-client-macos-universal.pkg');
    await expect(macOSLink).toHaveAttribute('data-download-artifact-fallback', 'wcf-client-macos-universal');
    await expect(macOSLink).toHaveText('Unavailable in this release');
    await expect(macOSLink).toHaveAttribute('aria-disabled', 'true');
    await expect(macOSLink).not.toHaveAttribute('data-release-bound', 'true');
    await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos');
    await expect(page.locator('[data-platform-state="macos"]')).toContainText('signed and notarized macOS package');
    const macOSMetadata = page.locator('[data-release-artifact="wcf-client-macos-universal.pkg"]');
    await expect(macOSMetadata.locator('[data-release-filename]')).toHaveText('wcf-client-macos-universal');
    await expect(macOSMetadata.locator('[data-release-checksum]')).toHaveText('a'.repeat(64));
    await expect(macOSMetadata.locator('xpath=..').locator('[data-release-signing]')).toContainText('unsigned');
    await expect(page.locator('[data-release-artifact="wcf-client-linux-arm64.rpm"]')
      .locator('xpath=..').locator('[data-release-validation]')).toContainText('not covered');
    await expect(page.locator('[data-download-checksums]')).toHaveAttribute(
      'href',
      '/downloads/checksums.txt?version=1.2.3',
    );
  });

  test('schema-v4 binds the macOS package and renders the dashboard-first lifecycle in both languages', async ({ page }) => {
    await serveDownloadPage(page, packagedMacOSPublishedMetadata());

    await page.goto('/get-started');
    const macOSLink = page.getByRole('link', { name: 'Download for macOS' });
    await expect(macOSLink).toHaveAttribute('data-release-bound', 'true');
    await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos?version=1.2.3');
    const macOSMetadata = page.locator('[data-release-artifact="wcf-client-macos-universal.pkg"]');
    await expect(macOSMetadata.locator('[data-release-filename]')).toHaveText('wcf-client-macos-universal.pkg');
    await expect(macOSMetadata.locator('xpath=..').locator('[data-release-signing]')).toContainText('Apple signing and notarization');
    await expect(macOSMetadata.locator('xpath=..').locator('[data-release-validation]')).toContainText('exact signed and notarized macOS package');
    await expect(page.locator('[data-i18n="dl.mac.reqs"]')).toHaveText(
      'Target: macOS 12, 13, 14, 15, or 26 · Intel or Apple silicon',
    );
    const macOSPanel = page.locator('#panel-macos');
    await expect(macOSPanel).toContainText('Verify and install the package');
    await expect(macOSPanel).toContainText('shasum -a 256 wcf-client-macos-universal.pkg');
    await expect(macOSPanel).toContainText('/Library/Application Support/WebCook/WCF Client/bin/wcf-client');
    await expect(macOSPanel).toContainText('Join Organization');
    await expect(macOSPanel).toContainText('If macOS is unavailable');
    await expect(macOSPanel).toContainText('MACOS_RELEASE_ENABLED=true');
    await expect(macOSPanel).not.toContainText('--app-id');
    await expect(macOSPanel).not.toContainText('curl -fsSL');

    await page.goto('/get-started?lang=ru');
    await expect(page.locator('[data-i18n="dl.mac.reqs"]')).toHaveText(
      'Целевая система: macOS 12, 13, 14, 15 или 26 · Intel или Apple silicon',
    );
    await expect(macOSPanel).toContainText('Проверьте и установите пакет');
    await expect(macOSPanel).toContainText('Подключиться к организации');
    await expect(macOSPanel).toContainText('Если macOS недоступна');
    await expect(macOSPanel).toContainText('MACOS_RELEASE_ENABLED=true');
    await expect(macOSPanel).not.toContainText('--app-id');
  });

  test('schema-v4 keeps stable downloads available while macOS is alpha and unpublished', async ({ page }) => {
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());

    await page.goto('/get-started');
    await expect(page.locator('#releaseMetadataStatus')).not.toHaveClass(/error/);
    await expect(page.locator('[data-download-artifact][data-release-bound="true"]')).toHaveCount(8);
    const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
    await expect(macOSLink).toHaveText('Unavailable in this release');
    await expect(macOSLink).toHaveAttribute('aria-disabled', 'true');
    await expect(macOSLink).not.toHaveAttribute('data-release-bound', 'true');
    await expect(macOSLink).toHaveAttribute('href', '/downloads/wcf-client-macos');
    await expect(page.locator('[data-platform-state="macos"]')).toContainText('Unavailable in this release');
    await expect(page.locator('[data-platform-state="macos"]')).toContainText('signed and notarized macOS package');
    const macOSMetadata = page.locator('[data-release-artifact="wcf-client-macos-universal.pkg"]');
    await expect(macOSMetadata.locator('[data-release-version]')).toHaveText('Not published in this release');
    await expect(page.getByRole('link', { name: 'Download for Windows' })).toHaveAttribute(
      'data-release-bound',
      'true',
    );
    await page.locator('[data-linux-other-toggle]').click();
    await expect(page.getByRole('link', { name: 'Download AMD64 .deb' })).toHaveAttribute(
      'data-release-bound',
      'true',
    );
  });

  test('the public RU landing reaches the maintained translated downloads page and keeps macOS visibly unavailable on desktop and mobile', async ({ page, context }) => {
    let macOSDownloadRequests = 0;
    await page.route('**/api/downloads/metadata', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(stablePublishedMetadataWithoutMacOS()),
    }));
    await context.route('**/downloads/wcf-client-macos*', route => {
      macOSDownloadRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/artifacts/wcf-client-macos-universal.pkg' } });
    });

    for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(viewport);
      await page.goto('/ru/');
      await Promise.all([
        page.waitForURL(/\/get-started\?lang=ru$/),
        page.getByRole('link', { name: 'Варианты развёртывания' }).click(),
      ]);

      await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
      const macOSLink = page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]');
      await expect(macOSLink).toHaveText('Недоступно в этом релизе');
      await expect(macOSLink).toHaveAttribute('aria-disabled', 'true');
      await expect(macOSLink).not.toHaveAttribute('data-release-bound', 'true');
      await expect(page.locator('[data-platform-state="macos"]')).toContainText('Недоступно в этом релизе');
      await expect(page.locator('#panel-macos')).toContainText('не заменяйте его старой оценочной сборкой');
      await expect(page.locator('body')).not.toContainText('raw-бинар');

      await macOSLink.evaluate(element => element.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })));
      await expect(page.locator('#downloadInitiationStatus')).toHaveAttribute('role', 'alert');
      await expect(page).toHaveURL(/\/get-started\?lang=ru$/);
    }

    expect(macOSDownloadRequests).toBe(0);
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
    await expect(page.locator('[data-i18n="dl.linux.desc"]')).toContainText('architecture-specific, not universal');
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

  test('Linux recommendation stays unavailable when only the opposite architecture is published', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux x86_64',
      architecture: 'x86',
      bitness: '64',
    });
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());

    await page.goto('/get-started');
    await page.evaluate(async () => {
      const copy = (window as typeof window & {
        releaseMessages: {
          en: unknown;
        };
        applyLinuxRecommendation: (artifacts: Map<string, { download_url: string }>, copy: unknown, lang: string) => Promise<void>;
      }).releaseMessages.en;
      const artifacts = new Map([
        ['wcf-client-linux-arm64.deb', { download_url: '/downloads/wcf-client-linux-arm64.deb?version=1.2.3' }],
        ['wcf-client-linux-arm64.rpm', { download_url: '/downloads/wcf-client-linux-arm64.rpm?version=1.2.3' }],
        ['wcf-client-linux-arm64', { download_url: '/downloads/wcf-client-linux-arm64?version=1.2.3' }],
      ]);
      await (window as typeof window & {
        applyLinuxRecommendation: (artifacts: Map<string, { download_url: string }>, copy: unknown, lang: string) => Promise<void>;
      }).applyLinuxRecommendation(artifacts, copy, 'en');
    });

    const recommended = page.locator('[data-linux-recommended-download]');
    await expect(recommended).toHaveAttribute('href', '/downloads/wcf-client-linux-amd64.deb');
    await expect(recommended).toHaveAttribute('aria-disabled', 'true');
    await expect(recommended).not.toHaveAttribute('data-release-bound', 'true');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Detected AMD64');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('No compatible artifact is published for this architecture in this release.');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Open Other Linux downloads for advanced choices.');
  });

  test('ARM64 recommendation never falls back to published AMD64 artifacts', async ({ page }) => {
    await mockLinuxClient(page, {
      userAgent: 'Mozilla/5.0 (X11; Fedora; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
      platform: 'Linux arm64',
      architecture: 'arm',
      bitness: '64',
    });
    await serveDownloadPage(page, stablePublishedMetadataWithoutMacOS());

    await page.goto('/get-started');
    await page.evaluate(async () => {
      const target = window as typeof window & {
        releaseMessages: { en: unknown };
        applyLinuxRecommendation: (artifacts: Map<string, { download_url: string }>, copy: unknown, lang: string) => Promise<void>;
      };
      const artifacts = new Map([
        ['wcf-client-linux-amd64.deb', { download_url: '/downloads/wcf-client-linux-amd64.deb?version=1.2.3' }],
        ['wcf-client-linux-amd64.rpm', { download_url: '/downloads/wcf-client-linux-amd64.rpm?version=1.2.3' }],
        ['wcf-client-linux-amd64', { download_url: '/downloads/wcf-client-linux-amd64?version=1.2.3' }],
      ]);
      await target.applyLinuxRecommendation(artifacts, target.releaseMessages.en, 'en');
    });

    const recommended = page.locator('[data-linux-recommended-download]');
    await expect(recommended).toHaveAttribute('href', '/downloads/wcf-client-linux-arm64.deb');
    await expect(recommended).toHaveAttribute('aria-disabled', 'true');
    await expect(recommended).not.toHaveAttribute('data-release-bound', 'true');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('Detected ARM64 / AArch64.');
    await expect(page.locator('[data-linux-recommended-summary]')).toContainText('No compatible artifact is published for this architecture in this release.');
  });

  test('the exact schema-v2 legacy release keeps macOS disabled and leaves unpublished packages unavailable', async ({ page }) => {
    await serveDownloadPage(page, legacyPublishedMetadata());

    await page.goto('/get-started');
    await expect(page.locator('#releaseMetadataStatus')).not.toHaveClass(/error/);
    await expect(page.locator('#releaseMetadataStatus')).toBeHidden();
    await expect(page.locator('[data-download-artifact][data-release-bound="true"]')).toHaveCount(4);
    await expect.poll(() => page.locator('[data-download-artifact][aria-disabled="true"]')
      .evaluateAll(elements => elements.map(element => element.getAttribute('data-download-artifact')).sort()))
      .toEqual([
        'wcf-client-linux-amd64.deb',
        'wcf-client-linux-amd64.rpm',
        'wcf-client-linux-arm64.deb',
        'wcf-client-linux-arm64.rpm',
        'wcf-client-macos-universal.pkg',
      ]);
    await page.locator('[data-linux-other-toggle]').click();
    await expect(page.getByRole('link', { name: 'Download AMD64 standalone binary' })).toHaveAttribute(
      'href',
      '/downloads/wcf-client-linux-amd64?version=1.2.3',
    );
    await expect(page.getByRole('link', { name: 'Download AMD64 .deb' })).toHaveAttribute(
      'href',
      '/downloads/wcf-client-linux-amd64.deb',
    );
    const checksums = page.locator('[data-download-checksums]');
    await expect(checksums).toBeHidden();
    await expect(checksums).toHaveAttribute('href', '/downloads/checksums.txt?version=1.2.3');
    await expect(checksums).not.toHaveAttribute('aria-disabled', 'true');
    await expect(page.locator('[data-platform-state="macos"]')).toContainText('signed and notarized macOS package');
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
    await expect(linuxPanel).toContainText('wcf-client --enroll-only');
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
