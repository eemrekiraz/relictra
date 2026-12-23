import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { EventInspector } from '../components/EventInspector'
import { Pager } from '../components/Pager'
import { Empty, ErrorNotice, SyntheticTag } from '../components/ui'
import { useCase, useEvents, useEvidence } from '../lib/api'
import { plural } from '../lib/format'
import { eventTypeName } from '../lib/names'
import { formatTime } from '../lib/time'

const PAGE = 100

export function EventsPage() {
  const id = useParams().id!
  const [params, setParams] = useSearchParams()
  const [filters, setFilters] = useState({ q: '', event_type: '', time: '' })
  const [offset, setOffset] = useState(0)
  const evidence = useEvidence(id)
  const active = Object.fromEntries(Object.entries(filters).filter(([, v]) => v.trim()))
  const { data, error } = useEvents(id, { ...active, limit: String(PAGE), offset: String(offset) })
  const e = evidence.data
  const c = useCase(e?.case_id ?? '', !!e).data
  const zone = c?.timezone ?? 'UTC'
  const selected = params.get('event')
  const set = (change: Partial<typeof filters>) => {
    setFilters({ ...filters, ...change })
    setOffset(0)
  }
  const types = Object.entries(data?.types ?? {}).sort((a, b) => b[1] - a[1])

  return (
    <div className={selected ? 'workspace with-inspector' : 'workspace'}>
      <div className="page events-page">
        {e && (
          <>
            <p className="label">
              <Link to={`/investigations/${e.case_id}?evidence=${e.id}`}>
                {c?.number ?? 'Investigation'}
              </Link>
              , {e.label}
            </p>
            <h1>Events in {e.original_filename}</h1>
            <p className="case-facts">
              {data && <span>{plural(data.total, Object.keys(active).length ? 'matching event' : 'event')}</span>}
              <span>In file order, times in {zone}</span>
              {e.synthetic && <SyntheticTag />}
            </p>
          </>
        )}
        <ErrorNotice error={evidence.error ?? error} />
        <div className="filters">
          <input
            type="search"
            aria-label="Find events"
            placeholder="Find in summary, user, event ID or provider"
            value={filters.q}
            onChange={(ev) => set({ q: ev.target.value })}
          />
          <select aria-label="Kind" value={filters.event_type} onChange={(ev) => set({ event_type: ev.target.value })}>
            <option value="">Every kind</option>
            {types.map(([type, count]) => (
              <option key={type} value={type}>
                {eventTypeName(type)} ({count.toLocaleString('en-US')})
              </option>
            ))}
          </select>
          <select aria-label="Time" value={filters.time} onChange={(ev) => set({ time: ev.target.value })}>
            <option value="">With or without a time</option>
            <option value="known">Time known</option>
            <option value="missing">Time not known</option>
          </select>
        </div>
        {data?.total === 0 && (
          <Empty title={types.length ? 'No event matches' : 'No events here yet'}>
            <p>
              {types.length
                ? 'Try fewer filters.'
                : 'Open the evidence in its investigation and extract its events first.'}
            </p>
          </Empty>
        )}
        {!!data?.items.length && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>User</th>
                  <th className="number">Event ID</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => {
                  const open = () => setParams({ event: String(item.seq) }, { replace: true })
                  return (
                    <tr
                      key={item.seq}
                      className={String(item.seq) === selected ? 'selected' : undefined}
                      onClick={open}
                    >
                      <td className="nowrap">
                        {item.time_utc ? (
                          <time dateTime={item.time_utc}>{formatTime(item.time_utc, zone).slice(0, 19)}</time>
                        ) : (
                          <span className="unplaced">Not known</span>
                        )}
                      </td>
                      <td>
                        <button type="button" className="row-link" onClick={open}>
                          <span className="label">{eventTypeName(item.event_type)}</span>
                          <span className="clamp">{item.summary}</span>
                        </button>
                      </td>
                      <td className="wrap-anywhere">{item.user_name}</td>
                      <td className="number">{item.event_code}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        {data && <Pager total={data.total} offset={offset} size={PAGE} onChange={setOffset} />}
      </div>
      {selected && (
        <EventInspector key={selected} evidenceId={id} seq={selected} zone={zone} onClose={() => setParams({}, { replace: true })} />
      )}
    </div>
  )
}
