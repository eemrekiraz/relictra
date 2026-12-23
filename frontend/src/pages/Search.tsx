import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { Pager } from '../components/Pager'
import { Empty, ErrorNotice, SyntheticTag } from '../components/ui'
import { useCases, useSearch } from '../lib/api'
import { plural } from '../lib/format'
import { eventTypeName } from '../lib/names'
import { formatTime } from '../lib/time'

const PAGE = 50

export function SearchPage() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const caseId = params.get('case') ?? ''
  const offset = Number(params.get('offset') ?? 0)
  const [text, setText] = useState(q)
  const cases = useCases().data ?? []
  const byId = Object.fromEntries(cases.map((c) => [c.id, c]))
  const { data, error, isFetching } = useSearch({
    q,
    limit: String(PAGE),
    offset: String(offset),
    ...(caseId && { case_id: caseId }),
  })
  const go = (next: { q?: string; case?: string; offset?: string }) => {
    const merged = { q, case: caseId, ...next }
    setParams(Object.fromEntries(Object.entries(merged).filter(([, v]) => v)))
  }
  const found = data && data.cases.length + data.evidence.length + data.events.total

  return (
    <div className="page">
      <h1>Global search</h1>
      <form
        className="filters"
        role="search"
        onSubmit={(e) => {
          e.preventDefault()
          go({ q: text.trim() })
        }}
      >
        <input
          type="search"
          aria-label="Search for"
          placeholder="A name, address, file path, event ID or hash"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <button type="submit" className="primary" disabled={!text.trim()}>
          Search
        </button>
        <select aria-label="Investigation" value={caseId} onChange={(e) => go({ case: e.target.value })}>
          <option value="">Every investigation</option>
          {cases.map((c) => (
            <option key={c.id} value={c.id}>
              {c.number}, {c.title}
            </option>
          ))}
        </select>
      </form>
      <ErrorNotice error={error} />
      {!q && (
        <p className="lede">
          Looks through investigations, evidence descriptions and every extracted event, including its original
          record. Files whose events have not been extracted are only found by name and hash.
        </p>
      )}
      {q && found === 0 && !isFetching && (
        <Empty title={`Nothing holds “${q}”`}>
          <p>Only evidence with extracted events can be searched inside. Try a shorter part of the text.</p>
        </Empty>
      )}
      {q && data && (
        <>
          {data.cases.length > 0 && (
            <section className="results">
              <h2>Investigations</h2>
              <ul>
                {data.cases.map((c) => (
                  <li key={c.id}>
                    <Link to={`/investigations/${c.id}`}>{c.title}</Link>
                    <span className="label">{c.number}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {data.evidence.length > 0 && (
            <section className="results">
              <h2>Evidence</h2>
              <ul>
                {data.evidence.map((e) => (
                  <li key={e.id}>
                    <Link to={`/investigations/${e.case_id}?evidence=${e.id}`}>{e.original_filename}</Link>
                    <span className="label">
                      {byId[e.case_id]?.number}, {e.label}
                    </span>
                    {e.synthetic && <SyntheticTag />}
                  </li>
                ))}
              </ul>
            </section>
          )}
          {data.events.total > 0 && (
            <section className="results">
              <h2>{plural(data.events.total, 'event')}</h2>
              <ul>
                {data.events.items.map((e) => {
                  const file = data.events.evidence[e.evidence_id]
                  const zone = byId[e.case_id]?.timezone
                  return (
                    <li key={`${e.evidence_id}:${e.seq}`}>
                      <Link to={`/evidence/${e.evidence_id}/events?event=${e.seq}`}>{e.summary}</Link>
                      <span className="label">
                        {e.time_utc ? formatTime(e.time_utc, zone) : 'Time not known'}, {eventTypeName(e.event_type)},{' '}
                        {byId[e.case_id]?.number}, {file?.label}
                      </span>
                      {file?.synthetic && <SyntheticTag />}
                    </li>
                  )
                })}
              </ul>
              <Pager total={data.events.total} offset={offset} size={PAGE} onChange={(o) => go({ offset: String(o) })} />
            </section>
          )}
        </>
      )}
    </div>
  )
}
