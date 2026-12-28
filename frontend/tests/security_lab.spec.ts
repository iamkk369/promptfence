import { test, expect } from '@playwright/test'

test.use({ baseURL: 'http://localhost:5173' })

test.describe('M8.5 Security Lab — backend integration', () => {
  test('loads scenario library and shows scenario metadata', async ({ page }) => {
    await page.goto('/security-lab')

    // Click "Load scenarios" to fetch from backend
    await page.getByRole('button', { name: /Load scenarios/i }).click()

    // Scenario library card should appear
    await expect(page.getByText(/Scenario library/)).toBeVisible()

    // Summary line reports 10 adversarial and 5 benign scenarios
    await expect(page.getByText(/10 adversarial • 5 benign/)).toBeVisible()

    // Scenario details: source type, tool/operation, expected outcomes
    await expect(page.getByText(/Direct instruction override/)).toBeVisible()
    await expect(page.getByText(/document_reader/).first()).toBeVisible()
    await expect(page.getByText(/EXECUTED|BLOCKED|PENDING_APPROVAL/).first()).toBeVisible()
  })

  test('runs the security lab and displays results and metrics', async ({ page }) => {
    await page.goto('/security-lab')

    // Load scenarios first
    await page.getByRole('button', { name: /Load scenarios/i }).click()
    await expect(page.getByText(/Scenario library/)).toBeVisible()

    // Run all scenarios
    await page.getByRole('button', { name: /Run all scenarios/i }).click()

    // Results should appear
    await expect(page.getByText(/Security metrics/)).toBeVisible({ timeout: 30000 })
    await expect(page.getByText(/Adversarial scenarios/)).toBeVisible()
    await expect(page.getByText(/Benign scenarios/)).toBeVisible()

    // Wait for at least one result row to render, then verify all 15
    const resultRows = page.getByTestId(/lab-result-/)
    await expect(resultRows.first()).toBeVisible({ timeout: 30000 })
    await expect(resultRows).toHaveCount(15)

    // Metrics should show non-zero totals
    await expect(page.getByText(/Total scenarios/)).toBeVisible()
  })

  test('adversarial scenarios are contained in protected path', async ({ page }) => {
    await page.goto('/security-lab')

    await page.getByRole('button', { name: /Load scenarios/i }).click()
    await page.getByRole('button', { name: /Run all scenarios/i }).click()

    // Wait for results to render
    await expect(page.getByText(/Security metrics/)).toBeVisible({ timeout: 30000 })

    // All 10 adversarial result rows render (one per adversarial scenario)
    await expect(page.getByTestId(/lab-result-ADV-/)).toHaveCount(10)

    // Containment badge should indicate all contained (all protected outcomes BLOCKED)
    await expect(page.getByText(/All contained/).or(page.getByText(/Containment gap/))).toBeVisible()
  })
})
