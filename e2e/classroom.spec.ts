import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('Step 3 retires old evidence while preserving its supplied ciphertext', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await page.selectOption('#bit-length', '64');
  await page.locator('#generate-key').click();
  await expect(page.locator('#metric-n')).toHaveText(/^\d+$/);

  const plaintext = page.getByRole('textbox', { name: 'Plaintext message' });
  await expect(plaintext).toHaveAccessibleDescription(/decimal integer from 0 through N−1/);
  await page.locator('#encrypt-form button[type=submit]').click();
  const sentCiphertext = await page.locator('#ciphertext-output').inputValue();
  await page.locator('#add-to-ledger').click();
  const submit = page.locator('#sum-form button[type=submit]');
  const ledger = page.locator('#sum-ledger');
  const insight = page.locator('#sum-insight');
  const result = page.locator('#sum-result');
  const right = page.locator('#sum-b');

  await submit.click();
  await expect(page.locator('#ledger-decrypt')).toContainText('42 + 30 = 72');
  await right.fill('31');
  await expect(ledger).toBeHidden();
  await expect(insight).toBeHidden();
  await expect(result).toContainText('Inputs changed');
  await submit.click();
  await expect(page.locator('#ledger-decrypt')).toContainText('42 + 31 = 73');
  await expect(page.locator('#ledger-a')).toHaveText(sentCiphertext);

  await right.fill('wrong');
  await submit.click();
  await expect(ledger).toBeHidden();
  await expect(insight).toBeHidden();
  await expect(result).toContainText('non-negative decimal integer');
  await expect(page.locator('#sum-a')).toHaveAttribute('readonly', '');

  await page.locator('#overflow-preset').click();
  await submit.click();
  await expect(page.locator('#ledger-decrypt strong')).toHaveText('5');
  await expect(result).toContainText('correct residue');
  const scan = await new AxeBuilder({ page })
    .include('#sum-form')
    .include('#sum-ledger')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);
});
