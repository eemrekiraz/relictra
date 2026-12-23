import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import { shot } from './helpers'

/** Every name and time in this image is made up. See tools/make_demo.py. */
const NAME = 'relictra-demo-SYNTHETIC.E01'
const DEMO = `../demo/${NAME}`

test('a disk image becomes events, relations and unusual activity', async ({ page, request }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const created = await request.post('/api/cases', {
    data: { title: 'Who copied Project Kestrel', timezone: 'Europe/Istanbul' },
  })
  const { id } = (await created.json()) as { id: string }
  const added = await request.post(`/api/cases/${id}/evidence`, {
    data: readFileSync(DEMO),
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-Evidence-Metadata': encodeURIComponent(JSON.stringify({ filename: NAME, synthetic: true })),
    },
  })
  const evidence = (await added.json()) as { id: string }

  await page.goto(`/investigations/${id}?evidence=${evidence.id}`)
  const details = page.getByRole('complementary')
  await expect(details.getByLabel('Which files')).toHaveValue('selected')
  await details.getByRole('button', { name: 'Extract events' }).click()
  await details.getByText('11 files read inside it').click()
  await expect(details.getByText('Partition 1\\Users\\alex\\NTUSER.DAT')).toBeVisible()
  await details.getByText('Notes on what was left out').click()
  await expect(details.getByText(/were not made into events/)).toBeVisible()
  await page.screenshot(shot('image'))

  // One event leads to the file inside the image and its own hash
  await details.getByRole('link', { name: /View 27\d events/ }).click()
  await page.getByLabel('Kind').selectOption('file.recycled')
  await page.getByRole('row').nth(1).click()
  await expect(details.getByText('File inside')).toBeVisible()
  await expect(details.getByText('Its SHA-256')).toBeVisible()

  await page.goto(`/unusual?case=${id}`)
  await page.getByRole('button', { name: 'Look for connections' }).click()
  await page.getByRole('row', { name: /24 files deleted in a short time/ }).click()
  await expect(details.getByText(/Tidying up, uninstalling and synchronising look like this too/)).toBeVisible()
  await page.screenshot(shot('unusual'))
  await page.getByLabel('Rule').selectOption('odd_hours')
  await expect(page.getByRole('row')).toHaveCount(2)

  await page.getByRole('link', { name: 'Relationship graph' }).click()
  await page.getByRole('button', { name: /^Device SYNTHETIC Stick/ }).click()
  await expect(details.getByText('SYN00012345', { exact: true })).toBeVisible()
  await page.screenshot(shot('graph-image'))
  await page.getByRole('link', { name: 'Timeline explorer' }).click()
  await expect(page.getByText(/events from 1 file/)).toBeVisible()
  await page.screenshot(shot('timeline-image'))
  expect(problems).toEqual([])
})
