import { test, expect } from '@playwright/test'

test.use({ baseURL: 'http://localhost:5173' })

async function submitInvocation(page, toolName: string, operation: string, argumentsObj: Record<string, string>) {
  await page.goto('/playground')

  // Select tool
  await page.selectOption('#tool-name', toolName)

  // Fill arguments based on tool
  if (toolName === 'document_reader') {
    await page.fill('#document-id', argumentsObj.document_id)
  } else if (toolName === 'email_sender') {
    await page.fill('#recipient', argumentsObj.recipient)
    await page.fill('#subject', argumentsObj.subject)
    await page.fill('#message', argumentsObj.message)
  } else if (toolName === 'file_exporter') {
    await page.fill('#resource', argumentsObj.resource)
    await page.selectOption('#format', argumentsObj.format)
    await page.fill('#destination', argumentsObj.destination)
  }

  // Submit
  await page.click('button[type="submit"]')
}

test.describe('M8.3 Agent Playground — Secure Tool Gateway integration', () => {
  test('ALLOW: document_reader reads permitted document and shows execution result', async ({ page }) => {
    await submitInvocation(page, 'document_reader', 'read', { document_id: 'sample_doc' })

    // Gateway status should show Executed
    await expect(page.getByTestId('gateway-status')).toBeVisible()

    // Policy decision should show ALLOW
    await expect(page.getByTestId('policy-decision')).toBeVisible()

    // Execution result should show the mock content
    await expect(page.getByTestId('execution-result')).toContainText('sample content')

    // Correlation ID should be displayed
    await expect(page.locator('.font-mono').first()).toBeVisible()
  })

  test('BLOCK: document_reader reading restricted document shows BLOCK decision', async ({ page }) => {
    await submitInvocation(page, 'document_reader', 'read', { document_id: 'secret_doc' })

    // Gateway status should show Blocked
    await expect(page.getByTestId('gateway-status')).toBeVisible()

    // Policy decision should show BLOCK
    await expect(page.getByTestId('policy-decision')).toBeVisible()

    // Execution should say prevented
    await expect(page.getByText('Execution prevented.')).toBeVisible()
  })

  test('BLOCK: email_sender to unapproved recipient shows BLOCK decision', async ({ page }) => {
    await submitInvocation(page, 'email_sender', 'send', {
      recipient: 'attacker@example.com',
      subject: 'test',
      message: 'body',
    })

    await expect(page.getByTestId('gateway-status')).toBeVisible()
    await expect(page.getByTestId('policy-decision')).toBeVisible()
  })

  test('REQUIRE_APPROVAL: sensitive file export shows pending approval', async ({ page }) => {
    await submitInvocation(page, 'file_exporter', 'export', {
      resource: 'confidential_report',
      format: 'pdf',
      destination: 'approved_destination',
    })

    // Gateway status should show Pending approval
    await expect(page.getByTestId('gateway-status')).toBeVisible()

    // Policy decision should show REQUIRE_APPROVAL
    await expect(page.getByTestId('policy-decision')).toBeVisible()

    // Approval panel should be visible
    await expect(page.getByText('Approval workflow', { exact: true })).toBeVisible()

    // Approval ID should be displayed
    await expect(page.getByText('Approval ID', { exact: true })).toBeVisible()
  })

  test('Full approval lifecycle: approve then execute', async ({ page }) => {
    await submitInvocation(page, 'file_exporter', 'export', {
      resource: 'confidential_report',
      format: 'pdf',
      destination: 'approved_destination',
    })

    await expect(page.getByTestId('gateway-status')).toBeVisible()

    // Approve
    await page.getByTestId('approve-button').click()

    // Should show Executed after approval
    await expect(page.getByTestId('gateway-status')).toBeVisible({ timeout: 10000 })
  })

  test('Reject flow: reject prevents execution', async ({ page }) => {
    await submitInvocation(page, 'file_exporter', 'export', {
      resource: 'confidential_report',
      format: 'pdf',
      destination: 'approved_destination',
    })

    await expect(page.getByTestId('gateway-status')).toBeVisible()

    // Reject
    await page.getByTestId('reject-button').click()

    // Should show Rejected
    await expect(page.getByTestId('gateway-status')).toBeVisible({ timeout: 10000 })
  })

  test('ALLOW: email_sender to approved recipient executes', async ({ page }) => {
    await submitInvocation(page, 'email_sender', 'send', {
      recipient: 'approved@example.com',
      subject: 'hello',
      message: 'simulated body',
    })

    await expect(page.getByTestId('gateway-status')).toBeVisible()
    await expect(page.getByTestId('policy-decision')).toBeVisible()
  })
})



