import { type FormEvent, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { AnalysisBar } from '../components/AnalysisBar'
import { AiSetup } from '../components/AiSetup'
import { CasePicker } from '../components/CasePicker'
import { EventInspector } from '../components/EventInspector'
import { Findings } from '../components/Findings'
import { Empty, ErrorNotice, Notice, Time } from '../components/ui'
import {
  type InquirySummary,
  type Job,
  request,
  useAi,
  useAnalysis,
  useCase,
  useChange,
  useGaps,
  useInquiries,
  useInquiry,
} from '../lib/api'
import { plural } from '../lib/format'
import { formatTime } from '../lib/time'

const STARTERS = [
  'What happened, in order?',
  'What could explain these events, and what speaks against each explanation?',
  'Which accounts were used, and from where?',
]
const isRunning = (i?: InquirySummary) => i?.status === 'queued' || i?.status === 'running'

export function AiPage() {
  const [params, setParams] = useSearchParams()
  const caseId = params.get('case') ?? ''
  if (caseId) return <CaseAi key={caseId} caseId={caseId} />
  return (
    <div className="page">
      <h1>AI investigator</h1>
      <CasePicker value="" onChange={(id) => setParams({ case: id })} />
    </div>
  )
}

function CaseAi({ caseId }: { caseId: string }) {
  const [params, setParams] = useSearchParams()
  const [question, setQuestion] = useState('')
  const c = useCase(caseId)
  const zone = c.data?.timezone ?? 'UTC'
  const ai = useAi()
  const analysis = useAnalysis(caseId)
  const asked = useInquiries(caseId)
  const shownId = params.get('question') ?? asked.data?.[0]?.id ?? ''
  const shown = useInquiry(shownId)
  const record = params.get('record')?.split(':') // evidence and number
  const start = useChange((text: string) => request<Job>('POST', `/cases/${caseId}/inquiries`, { question: text }))

  const set = (changes: Record<string, string | null>, replace = false) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key)
    setParams(next, { replace })
  }
  const ask = (e: FormEvent) => {
    e.preventDefault()
    start.mutate(question.trim(), {
      onSuccess: (job) => {
        setQuestion('')
        set({ question: job.id, record: null })
      },
    })
  }
  /** A suggestion is only put into the field. Asking stays the analyst's step. */
  const suggest = (text: string) => {
    setQuestion(text)
    document.getElementById('question')?.focus()
  }

  const state = analysis.data
  const ready = !!state?.current && !state.stale
  const busy = isRunning(asked.data?.[0])
  const locked = c.data?.status === 'closed' || c.data?.status === 'archived'
  return (
    <div className={record ? 'workspace with-inspector' : 'workspace'}>
      <div className="page ai-page">
        <div className="page-head">
          <h1>AI investigator</h1>
          <CasePicker value={caseId} onChange={(id) => setParams({ case: id })} />
        </div>
        <ErrorNotice error={c.error ?? ai.error ?? analysis.error ?? asked.error} />
        {state && !ready && <AnalysisBar caseId={caseId} state={state} zone={zone} />}
        {ai.data && <AiSetup state={ai.data} />}
        {ready && ai.data?.selected && !locked && (
          <form className="ask" onSubmit={ask}>
            <label htmlFor="question">Question about this investigation</label>
            <textarea
              id="question"
              rows={2}
              maxLength={1000}
              required
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && question.trim() && !busy) ask(e)
              }}
            />
            <div className="ask-foot">
              <small>
                {ai.data.selected}, on {ai.data.local ? 'this computer' : ai.data.url}. It reads a selection of the
                events, and every statement is checked against them.
              </small>
              <button type="submit" className="primary" disabled={busy || start.isPending || !question.trim()}>
                Ask
              </button>
            </div>
            {asked.data?.length === 0 && (
              <ul className="starters">
                {STARTERS.map((text) => (
                  <li key={text}>
                    <button type="button" className="quiet" onClick={() => suggest(text)}>
                      {text}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </form>
        )}
        {locked && <Notice tone="info">This investigation is {c.data!.status}. Reopen it to ask questions.</Notice>}
        <ErrorNotice error={start.error} />

        {asked.data && asked.data.length > 1 && (
          <label className="field earlier">
            <span className="label">Questions asked so far</span>
            <select value={shownId} onChange={(e) => set({ question: e.target.value, record: null })}>
              {asked.data.map((i) => (
                <option key={i.id} value={i.id}>
                  {formatTime(i.started_at, zone)} {i.question.length > 90 ? `${i.question.slice(0, 89)}…` : i.question}
                </option>
              ))}
            </select>
          </label>
        )}
        <ErrorNotice error={shown.error} />
        {shown.data && shown.data.case_id === caseId && (
          <article className="answer" aria-label="Answer">
            <h2>{shown.data.question}</h2>
            {isRunning(shown.data) ? (
              <Waiting id={shown.data.id} given={shown.data.prompt ? shown.data.given_count : null} />
            ) : (
              <>
                <p className="label">
                  {shown.data.model}, asked by {shown.data.started_by},{' '}
                  <Time at={shown.data.started_at} zone={zone} />
                </p>
                {shown.data.status === 'succeeded' ? (
                  <Findings
                    inquiry={shown.data}
                    zone={zone}
                    locked={locked}
                    selected={params.get('record')}
                    onRecord={(value) => set({ record: value }, true)}
                    onFollowUp={!locked && ready && ai.data?.selected ? suggest : undefined}
                  />
                ) : (
                  <Notice tone={shown.data.status === 'cancelled' ? 'warn' : 'bad'}>
                    There is no answer to this question. {shown.data.error}
                  </Notice>
                )}
              </>
            )}
          </article>
        )}
        <Limits caseId={caseId} />
      </div>
      {record && (
        <EventInspector
          key={record.join(':')}
          evidenceId={record[0]!}
          seq={record[1]!}
          zone={zone}
          showFile
          onClose={() => set({ record: null }, true)}
        />
      )}
    </div>
  )
}

function Waiting({ id, given }: { id: string; given: number | null }) {
  const cancel = useChange(() => request<Job>('POST', `/jobs/${id}/cancel`))
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    const timer = setInterval(() => setSeconds((s) => s + 1), 1000)
    return () => clearInterval(timer)
  }, [])
  return (
    <>
      <p className="running">
        <span role="status">
          {given === null
            ? 'Looking for the events that fit the question'
            : `The model is reading ${plural(given, 'event')} and writing its answer`}
        </span>
        <button type="button" disabled={cancel.isPending || cancel.isSuccess} onClick={() => cancel.mutate(undefined)}>
          {cancel.isSuccess ? 'Cancelling' : 'Cancel'}
        </button>
      </p>
      {seconds > 45 && (
        <p className="aside">
          Still working. Without a graphics card this can take several minutes. You can leave this page; the answer is
          kept.
        </p>
      )}
      <ErrorNotice error={cancel.error} />
    </>
  )
}

/** Fixed rules, so this is here with or without a model. */
function Limits({ caseId }: { caseId: string }) {
  const { data, error } = useGaps(caseId)
  return (
    <section className="limits">
      <h2>What this evidence cannot show</h2>
      <p className="aside">Found by fixed rules, not by the AI.</p>
      <ErrorNotice error={error} />
      {data?.length === 0 && (
        <Empty title="The rules found no gaps">
          <p>They only know some kinds. Evidence that was never collected cannot be noticed here.</p>
        </Empty>
      )}
      <dl>
        {data?.map((g) => (
          <div key={g.id}>
            <dt>{g.title}</dt>
            <dd>{g.explanation}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}
