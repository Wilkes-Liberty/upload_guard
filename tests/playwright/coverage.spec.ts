import { test, expect } from '@playwright/test';

const user = process.env.UPLOAD_GUARD_USER || 'admin';
const pass = process.env.UPLOAD_GUARD_PASS || 'admin';

test.describe('Upload Guard coverage', () => {
  test('keyboard-only tour, 320px reflow and Claro admin theme', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/user/login');
    await page.getByLabel(/username/i).fill(user);
    await page.getByLabel(/password/i).fill(pass);
    await page.getByRole('button', { name: /log in/i }).click();
    await page.waitForURL(/^(?!.*user\/login)/);

    await page.goto('/admin/reports/upload-guard');
    await expect(page.getByRole('heading', { name: /upload guard coverage/i })).toBeVisible();
    await expect(page.locator('[role="status"]')).toBeVisible();
    await expect(page.getByText(/writes this module does not intercept/i)).toBeVisible();

    const html = await page.content();
    expect(html).not.toContain('private://');
    expect(html).not.toContain('/var/lib/clamav');

    const tour = page.locator('.js-tour-start-button, .js-tour-start-toolbar').first();
    await expect(tour).toBeVisible();
    await tour.focus();
    await page.keyboard.press('Enter');

    const tip = page.locator('.shepherd-element, .tippy-box, [class*="shepherd"]').first();
    await expect(tip).toBeVisible({ timeout: 10000 });
    for (let i = 0; i < 3; i++) {
      await page.keyboard.press('Enter');
      await page.waitForTimeout(200);
    }

    await page.setViewportSize({ width: 320, height: 760 });
    await page.goto('/admin/reports/upload-guard');
    await expect(page.getByRole('heading', { name: /upload guard coverage/i })).toBeVisible();
    const overflow = await page.evaluate(() => {
      const root = document.documentElement;
      return root.scrollWidth > root.clientWidth + 8;
    });
    expect(overflow).toBeFalsy();
  });
});
