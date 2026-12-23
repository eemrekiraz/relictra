import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, type Page, test } from '@playwright/test'

const samples = '../backend/tests/samples'
const shot = (name: string) => ({
  path: join(process.env.SHOTS ?? join(process.env.E2E_DATA!, 'shots'), `${name}.png`),
})

async function add(page: Page, name: string, buffer: Buffer) {
  await page.getByRole('button', { name: 'Add evidence' }).click()
  const dialog = page.getByRole('dialog')
  await dialog
    .getByTestId('file-picker')
    .setInputFiles({ name, mimeType: 'application/octet-stream', buffer })
  await dialog.getByRole('button', { name: 'Add evidence' }).click()
  await expect(dialog.getByText(/Added as EV-/)).toBeVisible()
  await dialog.getByRole('button', { name: 'Close' }).last().click()
}

test('events are read from a Windows log and from a CSV export', async ({ page, request }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const created = await request.post('/api/cases', {
    data: { title: 'Event extraction', timezone: 'Europe/Istanbul' },
  })
  const { id } = (await created.json()) as { id: string }
  await page.goto(`/investigations/${id}`)

  // A published sample log that is cut off in the middle of a record
  await add(page, 'truncated-security.evtx', readFileSync(join(samples, 'truncated-security.evtx')))
  await page.getByRole('button', { name: /EV-001/ }).click()
  const details = page.getByRole('complementary')
  await details.getByRole('button', { name: 'Extract events' }).click()
  await expect(details.getByRole('link', { name: 'View 283 events' })).toBeVisible()
  await details.getByText('1 record not read').click()
  await expect(details.getByText(/record number 284/)).toBeVisible()
  await page.screenshot(shot('events-section'))

  await details.getByRole('link', { name: 'View 283 events' }).click()
  await expect(page.getByRole('heading', { name: 'Events in truncated-security.evtx' })).toBeVisible()
  await page.getByLabel('Kind').selectOption('logon.success')
  await expect(page.getByText('80 matching events')).toBeVisible()
  await page.getByRole('row').nth(1).click()
  await expect(details.getByText('The record states this time in UTC.')).toBeVisible()
  await expect(details.getByText('"EventRecordID"')).toBeVisible()
  await page.screenshot(shot('events'))

  // SYNTHETIC export written the way a Turkish Windows would save it
  const csv = Buffer.from(
    'zaman;olay;kullan\xfdc\xfd\r\n05.01.2026 12:12:00;login;sentetik\r\n05.01.2026 12:31:00;delete;sentetik\r\n',
    'latin1',
  )
  await page.goto(`/investigations/${id}`)
  await add(page, 'sentetik-olaylar.csv', csv)
  await page.getByRole('button', { name: /EV-002/ }).click()
  await details.getByRole('button', { name: 'Extract events' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByText(/not in the expected encoding/)).toBeVisible()
  await dialog.getByLabel('Text encoding').selectOption('cp1254')
  await expect(dialog.getByRole('columnheader', { name: 'kullanıcı' })).toBeVisible()
  await expect(dialog.getByRole('combobox', { name: /^Time/ })).toHaveValue('zaman')
  await expect(dialog.getByLabel('Written as')).toHaveValue('%d.%m.%Y %H:%M:%S')
  await dialog.getByLabel('Zone of times without an offset').selectOption('Europe/Istanbul')
  await page.screenshot(shot('mapping'))
  await dialog.getByRole('button', { name: 'Extract events' }).click()
  await details.getByRole('link', { name: 'View 2 events' }).click()
  await expect(page.getByText('2026-01-05 12:12:00')).toBeVisible()
  await page.getByRole('row').nth(1).click()
  await expect(details.getByText('The zone you chose was applied.')).toBeVisible()

  await page.setViewportSize({ width: 390, height: 844 })
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
  expect(overflow).toBeLessThanOrEqual(0)
  // The refused encoding is a 422 answer, which Chrome also writes to its console.
  expect(problems.filter((p) => !p.includes('422'))).toEqual([])
})
