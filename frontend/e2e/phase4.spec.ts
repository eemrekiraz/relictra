import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { extracted, samples, shot } from './helpers'

/**
 * A stand-in for Ollama. NOT a model: it returns the answer written below, so that the interface
 * and the checks can be tested. It points at the records it finds in the prompt.
 */
function standIn(): Server {
  const model = {
    name: 'stand-in:latest', digest: 'ab'.repeat(32), size: 1000, capabilities: ['completion'],
    details: { parameter_size: '0B', quantization_level: 'none' },
  }
  return createServer((req, res) => {
    let body = ''
    req.on('data', (part: Buffer) => (body += part.toString()))
    req.on('end', () => {
      if (req.url === '/api/version') return res.end(JSON.stringify({ version: '0.0.0-stand-in' }))
      if (req.url === '/api/tags') return res.end(JSON.stringify({ models: [model] }))
      const asked = JSON.parse(body) as { messages: { content: string }[]; format: { properties: object } }
      let answer: object = { event_types: ['account.created', 'group.member_added'], words: [], start: '', end: '' }
      if ('verdict' in asked.format.properties) {
        answer = { why: 'The records state it.', verdict: 'all' }
      } else if (!('event_types' in asked.format.properties)) {
        const lines = asked.messages.at(-1)!.content.split('\n')
        const find = (text: string) => /^E\d+/.exec(lines.find((l) => /^E\d+ /.test(l) && l.includes(text)) ?? '')?.[0]
        const created = find('account.created')
        const added = find('Builtin\\Administrators')
        answer = {
          observations: [
            { text: 'A record states that an account was created.', records: [created] },
            { text: 'mallory.exe ran at 23:59.', records: [created] },
            { text: 'The account was used from abroad.', records: ['E999'] },
          ],
          interpretations: [],
          hypotheses: [
            { title: 'Routine administration', text: 'Somebody set up a new administrator on purpose.', supports: [created, added], against: [], confidence: 'medium' },
            { title: 'A way back in', text: 'The account was made to keep access.', supports: [added], against: [created], confidence: 'high' },
          ],
          unverified: [],
          missing: [{ text: 'A change request for the new account', why: 'It would show whether it was planned.' }],
          answerable: 'partly',
          answer: { text: 'A new account was created and added to the administrators.', records: [created, added] },
          follow_up: ['Did the new account log on?'],
        }
      }
      const text = JSON.stringify(answer)
      setTimeout(() => {
        res.write(`${JSON.stringify({ message: { content: text.slice(0, 50) }, done: false })}\n`)
        res.end(`${JSON.stringify({ message: { content: text.slice(50) }, done: true, done_reason: 'stop' })}\n`)
      }, 700)
    })
  })
}

test('a question gives an answer whose records can be opened and judged', async ({ page, request }) => {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()))
  await request.put('/api/settings', { data: { analyst_name: 'Test Analyst' } })
  const created = await request.post('/api/cases', { data: { title: 'New administrator', timezone: 'Europe/Istanbul' } })
  const { id } = (await created.json()) as { id: string }
  await extracted(request, id, 'new-user-security.evtx', readFileSync(join(samples, 'new-user-security.evtx')))

  // Without Ollama: what to do, and what the fixed rules can say anyway
  await page.goto(`/investigations/${id}`)
  await page.getByRole('link', { name: 'Ask the AI' }).click()
  await expect(page.getByRole('heading', { name: 'The AI investigator needs Ollama' })).toBeVisible()
  await expect(page.getByText('No records of access to files')).toBeVisible()
  await page.getByRole('button', { name: 'Look for connections' }).click()
  await expect(page.getByText('Connections have not been looked for yet')).toHaveCount(0)
  await page.screenshot({ ...shot('ai-setup'), fullPage: true })

  const server = standIn()
  await new Promise<void>((done) => server.listen(8797, '127.0.0.1', done))
  try {
    // The page notices by itself that Ollama has been started
    const field = page.getByLabel('Question about this investigation')
    await expect(field).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: 'What happened, in order?' }).click()
    await expect(field).toHaveValue('What happened, in order?')
    await field.fill('Who made the new administrator, and why?')
    await page.getByRole('button', { name: 'Ask', exact: true }).click()
    await expect(page.getByRole('status').filter({ hasText: /The model is reading/ })).toBeVisible()

    const answer = page.getByRole('article', { name: 'Answer' })
    await expect(answer.getByText('The events given to the model answer this only in part.')).toBeVisible()
    await expect(answer.getByRole('heading', { name: 'Competing explanations' })).toBeVisible()
    const counted = answer.getByRole('region', { name: 'Counted in all events' })
    await expect(counted.getByRole('heading', { name: 'Account created' })).toBeVisible()
    await expect(counted.getByRole('button').first()).toBeEnabled()
    await answer.getByText(/^The second look at \d+ statements/).click()
    await expect(answer.getByText('Confirmed', { exact: true }).first()).toBeVisible()
    await expect(answer.getByText(/do not contain mallory.exe, 23:59/)).toBeVisible()
    await expect(answer.getByText('The model said high. RELICTRA lowered it.')).toBeVisible()
    await answer.getByText('1 statement of the model was refused').click()
    await expect(answer.getByText('It names a record that was not given to the model: E999.')).toBeVisible()

    await answer.locator('.record-link').first().click()
    const details = page.getByRole('complementary')
    await expect(details.getByRole('heading', { name: 'Original record' })).toBeVisible()
    await page.screenshot({ ...shot('ai-answer'), fullPage: true })
    await details.getByRole('button', { name: 'Close details' }).click()

    await answer.getByRole('button', { name: 'Accept', exact: true }).first().click()
    await answer.getByRole('button', { name: 'Add a note' }).click()
    await answer.getByLabel('Why you decided this').fill('Read both records')
    await answer.getByRole('button', { name: 'Save note' }).click()
    await expect(answer.getByText('Accepted by Test Analyst: Read both records')).toBeVisible()
    await page.reload()
    await expect(answer.getByText('Accepted by Test Analyst: Read both records')).toBeVisible()

    await answer.getByRole('button', { name: 'Did the new account log on?' }).click()
    await expect(field).toHaveValue('Did the new account log on?')

    await page.setViewportSize({ width: 390, height: 844 })
    await page.screenshot({ ...shot('narrow-ai'), fullPage: true })
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)

    await page.goto('/activity')
    await expect(page.getByText(/Accepted a statement of the AI/).first()).toBeVisible()
    await expect(page.getByText(/Asked the local model stand-in:latest/)).toBeVisible()
  } finally {
    server.closeAllConnections()
    server.close()
  }
  expect(problems).toEqual([])
})
