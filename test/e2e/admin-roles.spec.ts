import { test, expect } from '@playwright/test';

test.describe('Admin — Role Management', () => {
  test('admin page loads with roles tab active', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    // Header shows Role Management
    await expect(page.locator('text=Role Management')).toBeVisible();
    // Roles tab is active
    await expect(page.locator('#tab-roles')).toHaveClass(/tab-active/);
    // Role list should be populated
    await expect(page.locator('#role-list')).toBeVisible();
  });

  test('14 roles are displayed', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    // Wait for role cards to load (replace "Loading roles..." text)
    await expect(page.locator('#role-list')).not.toContainText('Loading roles');
    // Verify via API
    const resp = await page.request.get('/api/admin/roles');
    const roles = await resp.json();
    expect(roles.length).toBe(14);
  });

  test('click role to see details', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('#role-list')).not.toContainText('Loading roles');
    // Click on a role card — look for "ceo" or "support_agent" text
    const roleCard = page.locator('#role-list').locator('text=support_agent').first();
    await roleCard.click();
    // Modal should open with role details
    await expect(page.locator('#role-modal')).toBeVisible();
    await expect(page.locator('#f-name')).toHaveValue('support_agent');
  });

  test('create and delete a new role', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('#role-list')).not.toContainText('Loading roles');

    // Click "New Role" button
    await page.locator('text=+ New Role').click();
    await expect(page.locator('#role-modal')).toBeVisible();
    await expect(page.locator('#modal-title')).toContainText('Create');

    // Fill in role name
    await page.locator('#f-name').fill('test_e2e_role');
    // Set tokens
    await page.locator('#f-tokens').fill('1000');
    await page.locator('#f-rpm').fill('5');

    // Submit the form
    await page.locator('#btn-save').click();
    // Modal should close
    await expect(page.locator('#role-modal')).toBeHidden({ timeout: 5000 });

    // Verify the role exists via API
    const resp = await page.request.get('/api/admin/roles');
    const roles = await resp.json();
    const newRole = roles.find((r: any) => r.name === 'test_e2e_role');
    expect(newRole).toBeTruthy();

    // Delete it via API
    const delResp = await page.request.delete('/api/admin/roles/test_e2e_role');
    expect(delResp.ok()).toBeTruthy();

    // Verify deletion
    const resp2 = await page.request.get('/api/admin/roles');
    const roles2 = await resp2.json();
    const deleted = roles2.find((r: any) => r.name === 'test_e2e_role');
    expect(deleted).toBeFalsy();
  });

  test('AI assistant tab loads', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    // Switch to AI tab
    await page.locator('#tab-ai').click();
    // AI panel should be visible
    await expect(page.locator('#panel-ai')).toBeVisible();
    // Hero state should show
    await expect(page.locator('#ai-hero')).toBeVisible();
    await expect(page.locator('.ai-hero-title')).toContainText('Role Configuration Assistant');
    // Quick suggestion chips should be visible
    await expect(page.locator('#ai-suggestions')).toBeVisible();
    const chips = page.locator('.ai-chip');
    expect(await chips.count()).toBeGreaterThanOrEqual(3);
  });

  test('OPA policy tab shows Rego', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    // Switch to OPA tab
    await page.locator('#tab-opa').click();
    // OPA panel should be visible
    await expect(page.locator('#panel-opa')).toBeVisible();
    await expect(page.locator('text=OPA Policy Engine')).toBeVisible();
    // Rego code block should eventually have content
    await expect(page.locator('#opa-rego')).not.toBeEmpty({ timeout: 5000 });
    // Data block should have content
    await expect(page.locator('#opa-data')).not.toBeEmpty({ timeout: 5000 });
  });

  test('reset roles restores defaults', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    // Hit reset via API
    const resp = await page.request.post('/api/admin/reset');
    expect(resp.ok()).toBeTruthy();
    // Verify 14 roles
    const rolesResp = await page.request.get('/api/admin/roles');
    const roles = await rolesResp.json();
    expect(roles.length).toBe(14);
  });

  test('back to demo link works', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    await page.getByRole('link', { name: 'Back to demo' }).click();
    await page.waitForLoadState('networkidle');
    // Should navigate to main demo page
    await expect(page.locator('#hero h1')).toContainText('Meet Acme Fintech');
  });
});
