import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { type AnalysisState, isActive, type Job, request, useChange, useJob } from '../lib/api'
import { plural } from '../lib/format'
import { ErrorNotice, Notice, Time } from './ui'

/** Says which events the shown relations come from, and offers to look again. */
export function AnalysisBar({ caseId, state, zone }: { caseId: string; state: AnalysisState; zone: string }) {
  const client = useQueryClient()
  const [jobId, setJobId] = useState<string | null>(null)
  const job = useJob(jobId).data
  const start = useChange(() => request<Job>('POST', `/cases/${caseId}/analysis`))
  const cancel = useChange((id: string) => request<Job>('POST', `/jobs/${id}/cancel`))
  useEffect(() => {
    if (job && !isActive(job)) void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'job' })
  }, [job?.status])

  const { current, latest, stale } = state
  const running = latest?.status === 'queued' || latest?.status === 'running'
  const look = (label: string, primary: boolean) => (
    <button
      type="button"
      className={primary ? 'primary' : undefined}
      disabled={start.isPending}
      onClick={() => start.mutate(undefined, { onSuccess: (j) => setJobId(j.id) })}
    >
      {label}
    </button>
  )
  return (
    <div className="analysis">
      {running ? (
        <p className="running" role="status">
          <span>Looking for connections in {plural(state.event_count, 'event')}</span>
          {job && isActive(job) && (
            <button type="button" disabled={cancel.isPending} onClick={() => cancel.mutate(job.id)}>
              Cancel
            </button>
          )}
        </p>
      ) : current ? (
        stale ? (
          <Notice tone="warn">
            <p>
              The events have changed since these connections were found. What you see below can be incomplete or name
              events that are gone.
            </p>
            {look('Look again', true)}
          </Notice>
        ) : (
          <p className="running">
            <span>
              From {plural(current.event_count, 'event')}, found by {current.started_by},{' '}
              <Time at={current.started_at} zone={zone} />
            </span>
          </p>
        )
      ) : (
        <div className="empty">
          <h3>{state.event_count ? 'Connections have not been looked for yet' : 'No events in this investigation yet'}</h3>
          <p>
            {state.event_count
              ? `RELICTRA compares ${plural(state.event_count, 'event')} by fixed rules, on this computer. Each result names the events it rests on.`
              : 'Open its evidence and extract the events first.'}
          </p>
          {state.event_count > 0 && <p className="empty-action">{look('Look for connections', true)}</p>}
        </div>
      )}
      {!running && latest && latest.id !== current?.id && latest.error && (
        <Notice tone={latest.status === 'cancelled' ? 'warn' : 'bad'}>
          The latest attempt did not finish. {latest.error}
        </Notice>
      )}
      <ErrorNotice error={start.error ?? cancel.error} />
    </div>
  )
}
