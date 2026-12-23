import { createHash } from 'node:crypto'
import { chmodSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'

// SYNTHETIC test data. Not from a real computer or investigation.
const evtx = Buffer.concat([
  Buffer.from('ElfFile\0', 'latin1'),
  Buffer.from('SYNTHETIC RELICTRA TEST DATA'),
  Buffer.alloc(69_000),
])
const csv = Buffer.from(
  'time,event,user\n2026-01-05T09:12:00Z,login,synthetic-user\n2026-01-05T09:18:00Z,usb,synthetic-user\n',
)
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex')
const data = process.env.E2E_DATA!
const shot = (name: string) => ({ path: join(process.env.SHOTS ?? join(data, 'shots'), `${name}.png`) })

test('an investigation from first start to a detected change', async ({ page }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))

  await page.goto('/')
  await page.getByLabel('Analyst name').fill('Test Analyst')
  await page.getByRole('button', { name: 'Start working' }).click()
  await expect(page.getByText('No active investigations')).toBeVisible()

  await page.getByRole('link', { name: 'New investigation' }).click()
  await page.getByLabel('Case name').fill('Unauthorized file access')
  await page.getByLabel('Evidence source').fill('Windows workstation')
  await page.getByLabel('Operating system').fill('Windows 11')
  await page.getByLabel('Priority').selectOption('high')
  await page.getByLabel('Display time zone').selectOption('Europe/Istanbul')
  await page.screenshot(shot('new-case'))
  await page.getByRole('button', { name: 'Create investigation' }).click()
  await expect(page.getByRole('heading', { name: 'Unauthorized file access' })).toBeVisible()
  await expect(page.getByText('No evidence yet')).toBeVisible()

  // Browser upload with provenance and the right acquisition hash
  await page.getByRole('button', { name: 'Add evidence' }).click()
  const dialog = page.getByRole('dialog')
  await dialog
    .getByTestId('file-picker')
    .setInputFiles({ name: 'Güvenlik günlüğü.evtx', mimeType: 'application/octet-stream', buffer: evtx })
  await dialog.getByText('Where the evidence came from').click()
  await dialog.getByLabel('Acquired by').fill('A. Examiner')
  await dialog.getByLabel('Acquired at').fill('2026-01-05T12:30:00')
  await expect(dialog.getByText('2026-01-05T12:30:00+03:00')).toBeVisible()
  await dialog.getByLabel('SHA-256 from the acquisition report').fill(sha(evtx))
  await dialog.getByLabel('This is synthetic test data').check()
  await page.screenshot(shot('add-evidence'))
  await dialog.getByRole('button', { name: 'Add evidence' }).click()
  await expect(dialog.getByText('Added as EV-001')).toBeVisible()
  await dialog.getByRole('button', { name: 'Close' }).last().click()

  // Import from a path
  const source = join(data, '..', `synthetic-events-${process.pid}.csv`)
  writeFileSync(source, csv)
  await page.getByRole('button', { name: 'Add evidence' }).click()
  await dialog.getByRole('button', { name: 'Path on this computer' }).click()
  await dialog.getByLabel('Full path of the file').fill(source)
  await dialog.getByLabel('This is synthetic test data').check()
  await dialog.getByRole('button', { name: 'Add evidence' }).click()
  await expect(dialog.getByText('The file was added and verified.')).toBeVisible()
  await dialog.getByRole('button', { name: 'Close' }).last().click()
  await expect(page.getByRole('row')).toHaveCount(3)

  // Inspector shows the independently calculated hash
  await page.getByRole('button', { name: /EV-001/ }).click()
  const details = page.getByRole('complementary')
  await expect(details.getByText(sha(evtx))).toBeVisible()
  await expect(details.getByText('the file matched the SHA-256 from the acquisition report')).toBeVisible()
  await expect(details.getByRole('button', { name: 'Extract events' })).toBeVisible()
  await expect(details.getByText('Entered as 2026-01-05T12:30:00+03:00')).toBeVisible()
  await page.screenshot(shot('inspector'))

  // Change one byte on disk, behind RELICTRA's back
  const caseId = page.url().match(/investigations\/([^?]+)/)![1]!
  const evidenceId = new URL(page.url()).searchParams.get('evidence')!
  const stored = join(data, 'evidence', caseId, evidenceId, 'original.bin')
  const bytes = readFileSync(stored)
  bytes[5000]! ^= 1
  chmodSync(stored, 0o600)
  writeFileSync(stored, bytes)
  await details.getByRole('button', { name: 'Verify integrity now' }).click()
  await expect(details.getByText('The stored file no longer has the hash')).toBeVisible()
  await page.waitForTimeout(400)
  await page.screenshot(shot('mismatch'))

  await page.getByRole('button', { name: 'Close details' }).click()
  await page.getByRole('tab', { name: /Activity/ }).click()
  await expect(page.getByText('Verified EV-001: the hash does NOT match')).toBeVisible()

  // Closing the investigation stops new evidence
  await page.getByLabel('Status').selectOption('closed')
  await expect(page.getByRole('button', { name: 'Add evidence' })).toBeDisabled()
  await page.getByLabel('Status').selectOption('open')
  await expect(page.getByRole('button', { name: 'Add evidence' })).toBeEnabled()

  await page.getByRole('link', { name: 'Dashboard' }).click()
  await expect(page.getByText('1 stored file failed the latest integrity check.')).toBeVisible()
  await page.screenshot(shot('dashboard'))

  await page.getByRole('link', { name: 'Evidence library', exact: true }).click()
  await page.getByLabel('Find evidence').fill(sha(csv).slice(0, 10))
  await expect(page.getByRole('row')).toHaveCount(2)

  await page.getByRole('link', { name: 'Activity log' }).click()
  await page.getByRole('button', { name: 'Check the log' }).click()
  await expect(page.getByText(/The chain is intact across \d+ entries/)).toBeVisible()
  await page.screenshot(shot('activity'))

  await page.getByRole('link', { name: 'Settings' }).click()
  await expect(page.getByRole('heading', { name: 'Optional programs' })).toBeVisible()
  await page.screenshot({ ...shot('settings'), fullPage: true })

  // Phone width: nothing may scroll sideways
  await page.setViewportSize({ width: 390, height: 844 })
  for (const path of ['/', '/investigations', `/investigations/${caseId}?evidence=${evidenceId}`, '/activity', '/settings']) {
    await page.goto(path)
    await page.waitForLoadState('networkidle')
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
    expect(overflow, `sideways scroll on ${path}`).toBeLessThanOrEqual(0)
  }
  await page.goto('/')
  await page.screenshot(shot('phone'))
  expect(problems).toEqual([])
})

test('nothing is loaded from the internet', async ({ page }) => {
  const outside: string[] = []
  page.on('request', (r) => {
    if (!r.url().startsWith('http://127.0.0.1:8799') && !r.url().startsWith('data:')) outside.push(r.url())
  })
  for (const path of ['/', '/investigations', '/evidence', '/activity', '/settings']) {
    await page.goto(path)
    await page.waitForLoadState('networkidle')
  }
  expect(outside).toEqual([])
})
