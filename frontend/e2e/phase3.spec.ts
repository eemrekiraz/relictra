import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { extracted, samples, shot } from './helpers'

test('events from several files become a timeline, a graph and search results', async ({ page, request }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const created = await request.post('/api/cases', {
    data: { title: 'Who used the workstation', timezone: 'Europe/Istanbul' },
  })
  const { id } = (await created.json()) as { id: string }
  for (const name of ['truncated-security.evtx', 'new-user-security.evtx'])
    await extracted(request, id, name, readFileSync(join(samples, name)))
  // SYNTHETIC rows in the period of the sample log, one of them without a usable time
  const rows =
    'time,event,user,pc\n2015-08-09T09:20:00Z,opened plan.docx,sentetik,GREENDALEGOLD\n?,copied plan.docx,sentetik,GREENDALEGOLD\n'
  await extracted(request, id, 'sentetik.csv', Buffer.from(rows), { synthetic: true }, {
    mapping: { time_column: 'time', summary_column: 'event', user_column: 'user', computer_column: 'pc' },
  })

  // Timeline
  await page.goto(`/investigations/${id}`)
  await page.getByRole('link', { name: 'Open timeline' }).click()
  await expect(page.getByText('288 events from 3 files, times in Europe/Istanbul')).toBeVisible()
  await expect(page.getByText(/1 more event matches but has no known time/)).toBeVisible()
  const bars = page.getByRole('group', { name: /bars from/ })
  await bars.focus()
  await page.keyboard.press('ArrowRight')
  await page.keyboard.press('Enter')
  await expect(page.getByText(/matching event/)).toBeVisible()
  await expect(page.getByLabel('From', { exact: true })).not.toHaveValue('')
  await page.goBack()
  await expect(page.getByText('288 events from 3 files')).toBeVisible()
  await page.getByLabel('Computer').selectOption('GREENDALEGOLD')
  await expect(page.getByText('154 matching events')).toBeVisible()
  await page.getByRole('row').nth(2).click()
  const details = page.getByRole('complementary')
  await expect(details.getByText('The record states this time in UTC.')).toBeVisible()
  await expect(details.getByRole('link', { name: /EV-001, truncated-security/ })).toBeVisible()
  await page.screenshot(shot('timeline'))
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await page.getByLabel('Find in events and original records').fill('plan.docx')
  await page.getByRole('button', { name: 'Find', exact: true }).click()
  await expect(page.getByText('1 matching event,')).toBeVisible()

  // Relationship graph, opened on the same investigation
  await page.getByRole('link', { name: 'Relationship graph' }).click()
  await expect(page.getByText('Connections have not been looked for yet')).toBeVisible()
  await page.getByRole('button', { name: 'Look for connections' }).click()
  await expect(page.getByText(/From 289 events, found by Test Analyst/)).toBeVisible()
  const account = page.getByRole('button', { name: /^Account GREENDALEGOLD\\gold_administrator/ })
  await account.click()
  await expect(details.getByText('Relations in this view')).toBeVisible()
  await page.screenshot(shot('graph'))
  await details.getByRole('button', { name: /was added to Builtin\\Administrators/ }).click()
  await expect(details.getByRole('link', { name: /Member added/ })).toBeVisible()
  await details.getByRole('button', { name: 'Only its relations' }).click()
  await expect(page.getByRole('button', { name: 'Show the whole graph' }).first()).toBeVisible()
  await expect(page.getByRole('button', { name: /^Account sentetik/ })).toHaveCount(0)
  await page.screenshot(shot('graph-focus'))
  await details.getByRole('link', { name: 'Show on the timeline' }).click()
  await expect(page.getByText(/Only events that name the entity/)).toBeVisible()
  await page.goBack()

  await page.getByRole('tab', { name: /Linked events/ }).click()
  await page.getByLabel('Rule').selectOption('new_account_activity')
  await page.getByRole('row').nth(1).click()
  await expect(details.getByText(/name the same security identifier/)).toBeVisible()
  await expect(details.getByText(/^Created, /)).toBeVisible()
  await page.getByLabel('Rule').selectOption('')
  await page.screenshot(shot('linked'))

  // Search, and from a result to the record itself
  await page.getByRole('link', { name: 'Global search' }).click()
  await page.getByLabel('Search for').fill('gold_administrator')
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page.getByRole('heading', { name: /events$/ })).toBeVisible()
  await page.screenshot(shot('search'))
  await page.locator('.results a').first().click()
  await expect(details.getByRole('heading', { name: 'Original record' })).toBeVisible()

  await page.setViewportSize({ width: 390, height: 844 })
  for (const path of [`/timeline?case=${id}`, `/relationships?case=${id}`, '/search?q=plan']) {
    await page.goto(path)
    await page.waitForLoadState('networkidle')
    await page.screenshot(shot(`narrow-${path.split('?')[0]!.slice(1)}`))
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
    expect(overflow, path).toBeLessThanOrEqual(0)
  }
  expect(problems).toEqual([])
})
