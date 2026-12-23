import { Download } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { CasePicker } from '../components/CasePicker'
import { CopyButton, Empty, ErrorNotice, Field, Notice, Time } from '../components/ui'
import {
  type Job,
  type Mark,
  type Report,
  type ReportOptions,
  request,
  useCase,
  useChange,
  useJob,
  useMarks,
  useReports,
} from '../lib/api'
import { formatBytes, plural } from '../lib/format'

const isRunning = (r?: Report) => r?.status === 'queued' || r?.status === 'running'

export function ReportsPage() {
  const [params, setParams] = useSearchParams()
  const caseId = params.get('case') ?? ''
  return (
    <div className="page reports-page">
      <div className="page-head">
        <h1>Reports</h1>
        <CasePicker value={caseId} onChange={(id) => setParams({ case: id })} />
      </div>
      {caseId ? (
        <CaseReports key={caseId} caseId={caseId} />
      ) : (
        <Empty title="Choose an investigation">
          <p>A report holds the events you marked, the statements you accepted, and the original record behind each.</p>
        </Empty>
      )}
    </div>
  )
}

function CaseReports({ caseId }: { caseId: string }) {
  const c = useCase(caseId)
  const marks = useMarks(caseId)
  const made = useReports(caseId)
  const zone = c.data?.timezone ?? 'UTC'
  return (
    <>
      <ErrorNotice error={c.error ?? marks.error ?? made.error} />
      <div className="columns">
        <NewReport caseId={caseId} busy={isRunning(made.data?.[0])} />
        <section>
          <h2>Marked events {marks.data && <span className="label">{marks.data.length}</span>}</h2>
          {marks.data?.length === 0 && (
            <p className="aside">
              Open an event in the <Link to={`/timeline?case=${caseId}`}>timeline</Link> and mark it. Without marks, the
              report holds only the statements of the AI that you accepted.
            </p>
          )}
          <ul className="results">
            {marks.data?.map((m) => (
              <MarkRow key={m.event_key} mark={m} zone={zone} caseId={caseId} />
            ))}
          </ul>
        </section>
      </div>
      {!!made.data?.length && (
        <section className="made">
          <h2>Made so far</h2>
          <ul>
            {made.data.map((r) => (
              <ReportRow key={r.id} report={r} zone={zone} />
            ))}
          </ul>
        </section>
      )}
    </>
  )
}

function MarkRow({ mark, zone, caseId }: { mark: Mark; zone: string; caseId: string }) {
  const { event } = mark
  return (
    <li>
      <span className="label">{event?.time_utc ? <Time at={event.time_utc} zone={zone} /> : 'Time not known'}</span>
      {event ? (
        <Link to={`/timeline?case=${caseId}&event=${event.evidence_id}:${event.seq}`}>{event.summary}</Link>
      ) : (
        <>
          <span>{mark.summary}</span>
          <small>This event is no longer among the extracted events.</small>
        </>
      )}
      {mark.note && <p>{mark.note}</p>}
    </li>
  )
}

function NewReport({ caseId, busy }: { caseId: string; busy: boolean }) {
  const [options, setOptions] = useState<ReportOptions>({
    title: 'Investigation report',
    summary: '',
    connections: true,
    activity: false,
    verify: true,
    pdf: true,
  })
  const make = useChange(() => request<Job>('POST', `/cases/${caseId}/reports`, options))
  const set = (change: Partial<ReportOptions>) => setOptions({ ...options, ...change })
  const choice = (key: 'connections' | 'activity' | 'verify' | 'pdf', label: string, hint: string) => (
    <label className="choice">
      <input type="checkbox" checked={options[key]} onChange={(e) => set({ [key]: e.target.checked })} />
      <span>
        {label}
        <small>{hint}</small>
      </span>
    </label>
  )
  const submit = (e: FormEvent) => {
    e.preventDefault()
    make.mutate(undefined)
  }
  return (
    <form className="form" onSubmit={submit}>
      <h2>New report</h2>
      <Field label="Title">
        <input required maxLength={200} value={options.title} onChange={(e) => set({ title: e.target.value })} />
      </Field>
      <Field label="Summary" hint="In your own words. It opens the report, under your name.">
        <textarea rows={6} maxLength={20000} value={options.summary} onChange={(e) => set({ summary: e.target.value })} />
      </Field>
      <div className="choices">
        {choice('verify', 'Check every stored file first', 'Takes a new SHA-256 of each. Large images need minutes.')}
        {choice('connections', 'Include linked events', 'The groups that the fixed rules found.')}
        {choice('activity', 'Include the activity list', 'Every recorded step, with its hash.')}
        {choice('pdf', 'Also make a PDF', 'Printed by Edge or Chrome on this computer.')}
      </div>
      <ErrorNotice error={make.error} />
      <div className="form-actions">
        <button type="submit" className="primary" disabled={busy || make.isPending || !options.title.trim()}>
          Make report
        </button>
      </div>
    </form>
  )
}

function ReportRow({ report: r, zone }: { report: Report; zone: string }) {
  const job = useJob(isRunning(r) ? r.id : null).data
  const cancel = useChange(() => request<Job>('POST', `/jobs/${r.id}/cancel`))
  const file = (kind: 'html' | 'pdf') => `/api/reports/${r.id}/${kind}`
  return (
    <li>
      <div>
        <strong>
          {r.number}, {r.title}
        </strong>
        <small>
          {r.created_by}, <Time at={r.created_at} zone={zone} />
          {r.status === 'succeeded' && `, ${plural(r.finding_count, 'finding')}`}
        </small>
      </div>
      {isRunning(r) && (
        <div className="job" role="status">
          <span>
            {job && job.bytes_done < job.bytes_total ? 'Checking the stored files' : 'Writing the report'}
          </span>
          <button type="button" disabled={cancel.isPending} onClick={() => cancel.mutate(undefined)}>
            Cancel
          </button>
          {job && job.bytes_total > 0 && <progress value={job.bytes_done} max={job.bytes_total} />}
        </div>
      )}
      {r.error && <Notice tone={r.status === 'cancelled' ? 'warn' : 'bad'}>There is no report. {r.error}</Notice>}
      {r.html_sha256 && (
        <>
          <div className="actions">
            <a className="button" href={file('html')} target="_blank" rel="noreferrer">
              Open
            </a>
            {r.pdf_sha256 && (
              <a className="button" href={`${file('pdf')}?download=true`}>
                <Download size={15} aria-hidden /> PDF, {formatBytes(r.pdf_size!)}
              </a>
            )}
            <a className="button" href={`${file('html')}?download=true`}>
              <Download size={15} aria-hidden /> HTML, {formatBytes(r.html_size!)}
            </a>
          </div>
          {r.pdf_note && <Notice tone="warn">There is no PDF. {r.pdf_note}</Notice>}
          <Hash name="HTML" value={r.html_sha256} />
          {r.pdf_sha256 && <Hash name="PDF" value={r.pdf_sha256} />}
        </>
      )}
      <ErrorNotice error={cancel.error} />
    </li>
  )
}

const Hash = ({ name, value }: { name: string; value: string }) => (
  <div className="report-hash">
    <small>{name} SHA-256</small>
    <code>{value}</code>
    <CopyButton text={value} label={`Copy the SHA-256 of the ${name}`} />
  </div>
)
