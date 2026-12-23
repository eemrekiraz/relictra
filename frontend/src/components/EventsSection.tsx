import { useQueryClient } from '@tanstack/react-query'
import { ListTree } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import {
  type Evidence,
  isActive,
  type Job,
  type Mapping,
  request,
  type Run,
  type Scope,
  useChange,
  useFiles,
  useIssues,
  useJob,
  useRuns,
} from '../lib/api'
import { formatBytes, plural } from '../lib/format'
import { MappingDialog } from './MappingDialog'
import { ErrorNotice, Notice, Time } from './ui'

function Issues({ run }: { run: Run }) {
  const issues = useIssues(run.id)
  const total = run.skipped_count + run.warning_count
  const shown = issues.data?.filter((i) => i.kind !== 'note').length ?? 0
  return (
    <>
      <ErrorNotice error={issues.error} />
      <ol className="issues">
        {issues.data?.map((i) => (
          <li key={i.seq}>
            <strong>
              {i.locator}
              {i.kind === 'skipped' && ', not read'}
            </strong>
            <span>{i.message}</span>
          </li>
        ))}
      </ol>
      {issues.data && shown < total && (
        <small>
          Showing the first {shown} problems of {total.toLocaleString('en-US')}.
        </small>
      )}
    </>
  )
}

function IssueList({ run }: { run: Run }) {
  const [open, setOpen] = useState(false)
  // Notes come with formats that hold many files, and say what was left out on purpose.
  const notes = !!run.config.files
  if (run.skipped_count + run.warning_count === 0 && !notes) return null
  const parts = [
    run.skipped_count && `${plural(run.skipped_count, run.file_count ? 'item' : 'record')} not read`,
    run.warning_count && plural(run.warning_count, 'warning'),
    notes && 'Notes on what was left out',
  ].filter(Boolean)
  return (
    <details className="issue-list" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className={run.skipped_count ? 'has-skipped' : run.warning_count ? undefined : 'plain'}>{parts.join(', ')}</summary>
      {open && <Issues run={run} />}
    </details>
  )
}

function Files({ run }: { run: Run }) {
  const files = useFiles(run.id)
  return (
    <>
      <ErrorNotice error={files.error} />
      <ol className="issues">
        {files.data?.map((f) => (
          <li key={f.seq}>
            <strong>{f.path}</strong>
            <span>
              {plural(f.event_count, 'event')}, {formatBytes(f.size)}
            </span>
            <code>{f.sha256}</code>
            {f.note && <span>{f.note}</span>}
          </li>
        ))}
      </ol>
    </>
  )
}

function FileList({ run }: { run: Run }) {
  const [open, setOpen] = useState(false)
  if (run.file_count === 0) return null
  return (
    <details className="issue-list" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="plain">{plural(run.file_count, 'file')} read inside it</summary>
      {open && <Files run={run} />}
    </details>
  )
}

const WITH_SCOPE = ['ewf', 'raw_disk', 'zip', 'mft', 'usn_journal']

export function EventsSection({ evidence: e, zone }: { evidence: Evidence; zone: string }) {
  const client = useQueryClient()
  const runs = useRuns(e.id)
  const [mapping, setMapping] = useState(false)
  const [jobId, setJobId] = useState<string | null>(null)
  const job = useJob(jobId).data
  const [chosenScope, setScope] = useState<Scope | null>(null)
  const start = useChange((chosen?: Mapping) =>
    request<Job>('POST', `/evidence/${e.id}/parse`, chosen ? { mapping: chosen } : { files: scope }),
  )
  const cancel = useChange((id: string) => request<Job>('POST', `/jobs/${id}/cancel`))
  useEffect(() => {
    if (job && !isActive(job))
      void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'job' })
  }, [job?.status])

  const latest = runs.data?.[0]
  const current = runs.data?.find((r) => r.is_current)
  const scope = chosenScope ?? current?.config.files ?? 'selected'
  const running = latest?.status === 'queued' || latest?.status === 'running'
  // Text that was not recognised may still be a CSV in an older encoding.
  const mappable = ['csv', 'json', 'jsonl', 'unknown'].includes(e.format)

  if (e.parsing_status !== 'available' && !mappable)
    return (
      <section>
        <h3>Events</h3>
        <p className="aside">
          {e.parsing_status === 'unsupported'
            ? 'This file holds nothing RELICTRA can read events from. It is kept as is.'
            : 'RELICTRA cannot read events from this format. The file is kept as is.'}
        </p>
      </section>
    )

  const submit = (chosen?: Mapping) =>
    start.mutate(chosen, {
      onSuccess: (j) => {
        setJobId(j.id)
        setMapping(false)
      },
    })

  return (
    <section>
      <h3>Events</h3>
      {current && (
        <>
          <Link className="button primary wide" to={`/evidence/${e.id}/events`}>
            <ListTree size={16} aria-hidden /> View {plural(current.event_count, 'event')}
          </Link>
          <FileList run={current} />
          <IssueList run={current} />
          <p className="aside">
            Read with {current.engine}
            {current.config.segments && `, together with ${current.config.segments.map((s) => s.label).join(', ')},`} by {current.started_by}, <Time at={current.started_at} zone={zone} />
          </p>
        </>
      )}
      {running && (
        <p className="running" role="status">
          {latest.event_count
            ? `Reading events, ${latest.event_count.toLocaleString('en-US')} so far`
            : 'Checking the hash before reading events'}
          {job && isActive(job) && (
            <button type="button" disabled={cancel.isPending} onClick={() => cancel.mutate(job.id)}>
              Cancel
            </button>
          )}
        </p>
      )}
      {latest && !running && !latest.is_current && latest.error && (
        <Notice tone={latest.status === 'cancelled' ? 'warn' : 'bad'}>
          {current && 'The latest attempt did not finish. The events above are from the earlier one. '}
          {latest.error}
        </Notice>
      )}
      {!running && WITH_SCOPE.includes(e.format) && (
        <label className="field">
          <span>Which files</span>
          <select value={scope} onChange={(x) => setScope(x.target.value as Scope)}>
            <option value="selected">Those that usually matter</option>
            <option value="all">Every file, which takes longer</option>
          </select>
        </label>
      )}
      {!running && (
        <button
          type="button"
          className={current ? 'wide' : 'wide primary'}
          disabled={start.isPending}
          onClick={() => (mappable ? setMapping(true) : submit())}
        >
          {current ? 'Extract events again' : 'Extract events'}
        </button>
      )}
      {!mapping && <ErrorNotice error={start.error ?? cancel.error} />}
      {mapping && (
        <MappingDialog
          evidence={e}
          previous={current?.config}
          pending={start.isPending}
          error={start.error}
          onSubmit={submit}
          onClose={() => setMapping(false)}
        />
      )}
    </section>
  )
}
