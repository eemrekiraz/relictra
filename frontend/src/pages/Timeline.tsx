import { X } from 'lucide-react'
import { Fragment, useState } from 'react'
import { useSearchParams } from 'react-router'
import { CasePicker } from '../components/CasePicker'
import { EventInspector } from '../components/EventInspector'
import { Histogram } from '../components/Histogram'
import { Pager } from '../components/Pager'
import { Empty, ErrorNotice, SyntheticTag } from '../components/ui'
import { type Evidence, type Facets, type Timeline, useCase, useCaseEvidence, useFacets, useHistogram, useTimeline } from '../lib/api'
import { plural } from '../lib/format'
import { eventTypeName } from '../lib/names'
import { formatTime, withOffset } from '../lib/time'

const PAGE = 100
const FILTERS = ['q', 'event_type', 'evidence_id', 'computer', 'entity', 'start', 'end']

/** "2026-01-05T12:30:00" in the zone of the investigation, for a date and time field */
const asLocal = (iso: string | null, zone: string) =>
  iso ? formatTime(iso, zone).slice(0, 19).replace(' ', 'T') : ''

export function TimelinePage() {
  const [params, setParams] = useSearchParams()
  const caseId = params.get('case') ?? ''
  return (
    <>
      {caseId ? (
        <CaseTimeline key={caseId} caseId={caseId} />
      ) : (
        <div className="page">
          <h1>Timeline explorer</h1>
          <CasePicker value="" onChange={(id) => setParams({ case: id })} />
        </div>
      )}
    </>
  )
}

function CaseTimeline({ caseId }: { caseId: string }) {
  const [params, setParams] = useSearchParams()
  const offset = Number(params.get('offset') ?? 0)
  const active = new URLSearchParams([...params].filter(([k, v]) => FILTERS.includes(k) && v))
  const paged = new URLSearchParams(active)
  paged.set('limit', String(PAGE))
  paged.set('offset', String(offset))

  const c = useCase(caseId)
  const zone = c.data?.timezone ?? 'UTC'
  const facets = useFacets(caseId).data
  const timeline = useTimeline(caseId, paged)
  const histogram = useHistogram(caseId, active)
  const data = timeline.data
  const selected = params.get('event')?.split(':') // evidence and number

  /** Everything the analyst sees is in the address, so Back returns to the earlier view. */
  const set = (changes: Changes, replace = false) => {
    const next = new URLSearchParams(params)
    if (!('event' in changes)) next.delete('event')
    if (!('event' in changes) && !('offset' in changes)) next.delete('offset')
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key)
    setParams(next, { replace })
  }
  const files = (useCaseEvidence(caseId).data ?? []).filter((e) => facets?.evidence[e.id])
  const nothing = facets && Object.keys(facets.types).length === 0

  return (
    <div className={selected ? 'workspace with-inspector' : 'workspace'}>
      <div className="page events-page">
        <div className="page-head">
          <h1>Timeline explorer</h1>
          <CasePicker value={caseId} onChange={(id) => setParams({ case: id })} />
        </div>
        <ErrorNotice error={c.error ?? timeline.error ?? histogram.error} />
        {nothing ? (
          <Empty title="No events in this investigation yet">
            <p>Open its evidence and extract the events. They appear here together, in time order.</p>
          </Empty>
        ) : (
          <>
            {histogram.data && (
              <Histogram
                data={histogram.data}
                zone={zone}
                onRange={(start, end) => set({ start: start.toISOString(), end: end.toISOString() })}
              />
            )}
            <Filters params={params} facets={facets} files={files} zone={zone} set={set} />
            <p className="case-facts" role="status">
              {data && (
                <span>
{active.size ? plural(data.total, 'matching event') : `${plural(data.total, 'event')} from ${plural(files.length, 'file')}`},{' '}
                  times in {zone}
                </span>
              )}
              {active.size > 0 && (
                <button
                  type="button"
                  className="quiet"
                  onClick={() => setParams({ case: caseId })}
                >
                  <X size={14} aria-hidden /> Clear filters
                </button>
              )}
            </p>
            {params.get('entity') && (
              <p className="aside">Only events that name the entity chosen in the relationship graph.</p>
            )}
            {!!data?.unplaced && (
              <p className="aside unplaced">
                {plural(data.unplaced, 'more event')} {data.unplaced === 1 ? 'matches but has' : 'match but have'} no known
                time, so {data.unplaced === 1 ? 'it is' : 'they are'} not on the timeline. Open the evidence to read{' '}
                {data.unplaced === 1 ? 'it' : 'them'}.
              </p>
            )}
            {data?.total === 0 && (
              <Empty title="No event matches">
                <p>Try fewer filters or a longer period.</p>
              </Empty>
            )}
            {!!data?.items.length && (
              <EventTable
                data={data}
                zone={zone}
                selected={params.get('event')}
                onSelect={(id) => set({ event: id }, true)}
              />
            )}
            {data && (
              <Pager total={data.total} offset={offset} size={PAGE} onChange={(o) => set({ offset: String(o) })} />
            )}
          </>
        )}
      </div>
      {selected && (
        <EventInspector
          key={params.get('event')}
          evidenceId={selected[0]!}
          seq={selected[1]!}
          zone={zone}
          showFile
          onClose={() => set({ event: null }, true)}
        />
      )}
    </div>
  )
}

type Changes = Record<string, string | null>

function Filters({
  params,
  facets,
  files,
  zone,
  set,
}: {
  params: URLSearchParams
  facets: Facets | undefined
  files: Evidence[]
  zone: string
  set: (changes: Changes) => void
}) {
  const applied = params.get('q') ?? ''
  const [text, setText] = useState(applied)
  const [skipped, setSkipped] = useState(false)
  // Back, or "Clear filters", changes the address without going through this form
  const [seen, setSeen] = useState(applied)
  if (seen !== applied) {
    setSeen(applied)
    setText(applied)
  }
  const setMoment = (key: 'start' | 'end', local: string) => {
    const value = local ? withOffset(local, zone) : null
    setSkipped(!!local && !value)
    if (value || !local) set({ [key]: value })
  }
  return (
    <form
      className="filters"
      role="search"
      onSubmit={(e) => {
        e.preventDefault()
        set({ q: text.trim() })
      }}
    >
      <input
        type="search"
        aria-label="Find in events and original records"
        placeholder="Find in events and original records"
        value={text}
        onChange={(e) => {
          setText(e.target.value)
          if (!e.target.value) set({ q: null })
        }}
      />
      <button type="submit">Find</button>
      <select aria-label="Kind" value={params.get('event_type') ?? ''} onChange={(e) => set({ event_type: e.target.value })}>
        <option value="">Every kind</option>
        {Object.entries(facets?.types ?? {})
          .sort((a, b) => b[1] - a[1])
          .map(([type, count]) => (
            <option key={type} value={type}>
              {eventTypeName(type)} ({count.toLocaleString('en-US')})
            </option>
          ))}
      </select>
      <select aria-label="Computer" value={params.get('computer') ?? ''} onChange={(e) => set({ computer: e.target.value })}>
        <option value="">Every computer</option>
        {Object.keys(facets?.computers ?? {}).map((name) => (
          <option key={name}>{name}</option>
        ))}
      </select>
      {files.length > 1 && (
        <select aria-label="Evidence" value={params.get('evidence_id') ?? ''} onChange={(e) => set({ evidence_id: e.target.value })}>
          <option value="">All evidence</option>
          {files.map((e) => (
            <option key={e.id} value={e.id}>
              {e.label}, {e.original_filename}
            </option>
          ))}
        </select>
      )}
      <label className="moment">
        From
        <input
          key={params.get('start')}
          type="datetime-local"
          step={1}
          defaultValue={asLocal(params.get('start'), zone)}
          onBlur={(e) => e.target.value !== e.target.defaultValue && setMoment('start', e.target.value)}
        />
      </label>
      <label className="moment">
        Until
        <input
          key={params.get('end')}
          type="datetime-local"
          step={1}
          defaultValue={asLocal(params.get('end'), zone)}
          onBlur={(e) => e.target.value !== e.target.defaultValue && setMoment('end', e.target.value)}
        />
      </label>
      {skipped && (
        <small className="field-error" role="alert">
          That moment does not exist in {zone}: the clocks were moved past it.
        </small>
      )}
    </form>
  )
}

function EventTable({
  data,
  zone,
  selected,
  onSelect,
}: {
  data: Timeline
  zone: string
  selected: string | null
  onSelect: (id: string) => void
}) {
  let day = ''
  return (
    <div className="table-wrap">
      <table className="timeline">
        <thead>
          <tr>
            <th>Time</th>
            <th>Event</th>
            <th>User</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((item) => {
            const id = `${item.evidence_id}:${item.seq}`
            const written = formatTime(item.time_utc!, zone)
            const isNewDay = written.slice(0, 10) !== day
            day = written.slice(0, 10)
            const file = data.evidence[item.evidence_id]
            return (
              <Fragment key={id}>
                {isNewDay && (
                  <tr className="day">
                    <th colSpan={4} scope="rowgroup">
                      {day}
                    </th>
                  </tr>
                )}
                <tr
                  className={id === selected ? 'selected' : undefined}
                  onClick={() => onSelect(id)}
                >
                  <td className="nowrap">
                    <time dateTime={item.time_utc!} title={written}>
                      {written.slice(11, 19)}
                    </time>
                  </td>
                  <td>
                    <button type="button" className="row-link">
                      <span className="label">{eventTypeName(item.event_type)}</span>
                      <span className="clamp">{item.summary}</span>
                    </button>
                  </td>
                  <td className="wrap-anywhere">{item.user_name}</td>
                  <td>
                    <span title={file?.original_filename}>{file?.label}</span>
                    {file?.synthetic && <> <SyntheticTag /></>}
                  </td>
                </tr>
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
