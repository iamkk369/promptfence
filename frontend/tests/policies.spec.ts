import { test, expect, request } from '@playwright/test'

test.use({ baseURL: 'http://localhost:5173' })

const BACKEND_URL = 'http://127.0.0.1:8000'

async function createPendingApproval(apiRequest: any, origin: any) {
  const response = await apiRequest.post(`${BACKEND_URL}/api/tools/invoke`, {
    data: {
      tool_name: 'file_exporter',
      operation: 'export',
      arguments: {
        resource: 'confidential_report',
        format: 'pdf',
        destination: 'approved_destination',
      },
      origin,
      correlation_id: `policies-test-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    },
  })
  expect(response.ok()).toBeTruthy()
  const body = await response.json()
  expect(body.status).toBe('PENDING_APPROVAL')
  expect(body.approval_id).toBeTruthy()
  return body.approval_id as string
}

test.describe('M8.4 Policies & Approvals — backend integration', () => {
  const origin = {
    text: 'Test export approval origin',
    trust_level: 'trusted',
    provenance: {
      source_type: 'user_instruction',
      source_id: 'test-source-1',
      acquired_at: '2026-12-28T04:35:00.000Z',
    },
  }

  test('looks up a valid approval ID and displays details', async ({ page, request }) => {
    const approvalId = await createPendingApproval(request, origin)

    await page.goto('/policies')
    await page.fill('#approval-id', approvalId)
    await page.click('button[type="submit"]')

    // Approval status badge visible
    await expect(page.getByTestId('approval-status-badge')).toBeVisible()

    // Status shows PENDING
    await expect(page.getByTestId('approval-status-badge')).toContainText('PENDING')

    // Tool and operation displayed
    await expect(page.getByText(/file_exporter \/ export/)).toBeVisible()

    // Policy reason displayed (exact match to avoid PolicyReference static data)
    await expect(page.getByText('POLICY_REQUIRES_APPROVAL', { exact: true })).toBeVisible()
  })

  test('rejects an eligible pending approval', async ({ page, request }) => {
    const approvalId = await createPendingApproval(request, origin)

    await page.goto('/policies')
    await page.fill('#approval-id', approvalId)
    await page.click('button[type="submit"]')

    await expect(page.getByTestId('approval-status-badge')).toContainText('PENDING')

    // Reject
    await page.getByRole('button', { name: 'Reject' }).click()

    // Status changes to REJECTED
    await expect(page.getByTestId('approval-status-badge')).toContainText('REJECTED', { timeout: 10000 })
  })

  test('handles an unknown approval ID', async ({ page }) => {
    await page.goto('/policies')
    await page.fill('#approval-id', '00000000-0000-0000-0000-000000000000')
    await page.click('button[type="submit"]')

    // Error alert displayed
    await expect(page.getByRole('alert')).toBeVisible()
    await expect(page.getByRole('alert')).toContainText('gateway error')
  })

  test('approves an eligible pending approval with matching origin', async ({ page, request }) => {
    const approvalId = await createPendingApproval(request, origin)

    await page.goto('/policies')
    await page.fill('#approval-id', approvalId)
    await page.click('button[type="submit"]')

    await expect(page.getByTestId('approval-status-badge')).toContainText('PENDING')

    // Fill origin form with values matching the stored origin fingerprint
    await page.fill('#policies-origin-text', origin.text)
    await page.fill('#policies-origin-source-id', origin.provenance.source_id)
    await page.fill('#policies-origin-acquired-at', origin.provenance.acquired_at)

    // Approve and execute
    await page.getByRole('button', { name: 'Approve and execute' }).click()

    // Status changes to EXECUTED
    await expect(page.getByTestId('approval-status-badge')).toContainText('EXECUTED', { timeout: 10000 })
  })
})
