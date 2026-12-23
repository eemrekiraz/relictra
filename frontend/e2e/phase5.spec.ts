import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { extracted, samples, shot } from './helpers'

test('marked events become a report that can be opened and downloaded', async ({ page, request, context }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const created = await request.post('/api/cases', { data: { title: 'New administrator', timezone: 'Europe/Istanbul' } })
  const { id } = (await created.json()) as { id: string }
  await extracted(request, id, 'new-user-security.evtx', readFileSync(join(samples, 'new-user-security.evtx')))

  await page.goto(`/timeline?case=${id}`)
  await page.getByRole('button', { name: /Account created/ }).first().click()
  const details = page.getByRole('complementary')
  await details.getByRole('button', { name: 'Mark for the report' }).click()
  await details.getByLabel('Why this event matters').fill('Nobody asked for this account')
  await details.getByRole('button', { name: 'Mark event' }).click()
  await expect(details.getByText('Marked for the report')).toBeVisible()
  await page.screenshot({ ...shot('mark-event') })

  await page.getByRole('link', { name: 'Reports' }).click()
  await expect(page.getByText('Nobody asked for this account')).toBeVisible()
  await page.getByLabel('Title').fill('A new administrator')
  await page.getByLabel('Summary').fill('An account was created and made an administrator.')
  await page.getByRole('button', { name: 'Make report' }).click()
  const open = page.getByRole('link', { name: 'Open', exact: true })
  await expect(open).toBeVisible({ timeout: 30_000 })
  await page.screenshot({ ...shot('reports'), fullPage: true })

  const download = page.waitForEvent('download')
  await page.getByRole('link', { name: /^PDF/ }).click()
  expect((await download).suggestedFilename()).toMatch(/^RLX-.*-R1\.pdf$/)

  const [report] = await Promise.all([context.waitForEvent('page'), open.click()])
  await expect(report.getByRole('heading', { name: 'A new administrator' })).toBeVisible()
  await report.getByRole('link', { name: 'R1' }).first().click()
  await expect(report.getByRole('heading', { name: /^R1/ })).toBeInViewport()
  await report.screenshot({ ...shot('report'), fullPage: true })

  await page.setViewportSize({ width: 390, height: 844 })
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
  expect(overflow).toBeLessThanOrEqual(0)
  await page.goto('/activity')
  await expect(page.getByText(/Made report RLX-.*-R1, A new administrator/)).toBeVisible()
  expect(problems).toEqual([])
})

test('two investigations show what they share and how much it means', async ({ page, request }) => {
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const mapping = { time_column: 'time', summary_column: 'event', user_column: 'user', computer_column: 'pc' }
  const ids: string[] = []
  for (const [title, pc, day] of [
    ['Office theft', 'OFFICE-PC', '05'],
    ['Lost laptop', 'LAPTOP-7', '06'],
  ] as const) {
    const created = await request.post('/api/cases', { data: { title, timezone: 'Europe/Istanbul' } })
    const { id } = (await created.json()) as { id: string }
    ids.push(id)
    const rows = `time,event,user,pc\n2026-01-${day}T09:00:00Z,logged on,CORP\\mert,${pc}\n2026-01-08T09:00:00Z,logged off,CORP\\mert,${pc}\n`
    await extracted(request, id, `${pc}.csv`, Buffer.from(rows), { synthetic: true }, { mapping })
    await extracted(request, id, 'new-user-security.evtx', readFileSync(join(samples, 'new-user-security.evtx')))
    await request.post(`/api/cases/${id}/analysis`)
    await expect
      .poll(async () => ((await (await request.get(`/api/cases/${id}/analysis`)).json()) as { current: unknown }).current)
      .not.toBeNull()
  }
  await page.goto(`/investigations/${ids[0]}`)
  await page.getByRole('link', { name: 'Case comparison' }).click()
  await page.getByLabel('Second').selectOption(ids[1]!)
  await expect(page.getByRole('heading', { name: 'The same file in both 1' })).toBeVisible()
  await expect(page.getByRole('heading', { name: /^Same identifier/ })).toBeVisible()
  await expect(page.getByText('It is a reason to look, not a link.')).toBeVisible()
  await page.screenshot({ ...shot('compare'), fullPage: true })
  await page.getByRole('link', { name: 'CORP\\mert' }).first().click()
  await expect(page.getByRole('complementary')).toContainText('CORP\\mert')
})
