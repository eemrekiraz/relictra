import { join } from 'node:path'
import { type APIRequestContext, expect } from '@playwright/test'

export const samples = '../backend/tests/samples'
export const shot = (name: string) => ({
  path: join(process.env.SHOTS ?? join(process.env.E2E_DATA!, 'shots'), `${name}.png`),
})

/** Adds a file to an investigation and waits until its events have been extracted. */
export async function extracted(
  request: APIRequestContext,
  caseId: string,
  name: string,
  data: Buffer,
  extra: object = {},
  parse: object = {},
) {
  const added = await request.post(`/api/cases/${caseId}/evidence`, {
    data,
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-Evidence-Metadata': encodeURIComponent(JSON.stringify({ filename: name, ...extra })),
    },
  })
  const { id } = (await added.json()) as { id: string }
  await request.post(`/api/evidence/${id}/parse`, { data: parse })
  await expect
    .poll(async () => ((await (await request.get(`/api/evidence/${id}`)).json()) as { event_count: number }).event_count)
    .not.toBeNull()
}
