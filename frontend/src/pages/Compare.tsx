import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { CasePicker } from '../components/CasePicker'
import { kindIcons } from '../components/RelationMap'
import { Empty, ErrorNotice, Notice, Time } from '../components/ui'
import { type ComparedCase, type Comparison, type PlacedEvent, type SharedBasis, useComparison } from '../lib/api'
import { plural } from '../lib/format'
import { eventTypeName, kindNames, sharedNames } from '../lib/names'

const count = (n: number) => n.toLocaleString('en-US')

export function ComparePage() {
  const [params, setParams] = useSearchParams()
  const a = params.get('a') ?? ''
  const b = params.get('b') ?? ''
  const { data, error } = useComparison(a, b)
  const choose = (side: 'a' | 'b') => (id: string) => {
    const next = new URLSearchParams(params)
    next.set(side, id)
    setParams(next)
  }
  return (
    <div className="page compare-page">
      <h1>Case comparison</h1>
      <div className="pair">
        <CasePicker label="First" value={a} without={b} onChange={choose('a')} />
        <CasePicker label="Second" value={b} without={a} onChange={choose('b')} />
      </div>
      <ErrorNotice error={error} />
      {!(a && b) && (
        <Empty title="Choose two investigations">
          <p>RELICTRA looks for files, records, accounts, addresses and names that both have.</p>
        </Empty>
      )}
      {data && <Result data={data} />}
    </div>
  )
}

function Result({ data }: { data: Comparison }) {
  const { a, b } = data
  const nothing = !data.same_files.length && !data.same_records.total && !data.shared.length
  const waiting = [a, b].filter((c) => c.analysis !== 'current' && c.event_count > 0)
  return (
    <>
      <div className="pair sides">
        <Side side={a} />
        <Side side={b} />
      </div>
      <p className="overlap">
        {data.overlap_start ? (
          <>
            Both have events between <Time at={data.overlap_start} zone={a.timezone} /> and{' '}
            <Time at={data.overlap_end!} zone={a.timezone} />.
          </>
        ) : (
          'Their events do not fall in the same period.'
        )}
      </p>
      {waiting.map((c) => (
        <Notice key={c.id} tone="warn">
          {c.analysis === 'none'
            ? `Connections have not been looked for in ${c.number}, so its accounts, addresses and names cannot be compared yet. `
            : `The events of ${c.number} have changed since connections were last looked for. Names below can be out of date. `}
          <Link to={`/relationships?case=${c.id}`}>Look for connections</Link>
        </Notice>
      ))}
      {nothing && !waiting.length && (
        <Empty title="Nothing in common was found">
          <p>That does not show that the two are unrelated. Only files, Windows records and names in events are compared.</p>
        </Empty>
      )}
      {data.same_files.length > 0 && (
        <Part title="The same file in both" count={data.same_files.length}>
          <p className="aside">Equal SHA-256 values. This is one piece of evidence, not two, and what they share below can come from it alone.</p>
          <ul className="twins">
            {data.same_files.map((f) => (
              <li key={f.a + f.b}>
                <strong>{f.filename}</strong>
                <small>
                  {f.a} in {a.number}, {f.b} in {b.number}
                </small>
                <code>{f.sha256}</code>
              </li>
            ))}
          </ul>
        </Part>
      )}
      {data.same_records.total > 0 && (
        <Part title="The same Windows records in different files" count={data.same_records.total}>
          <p className="aside">Equal computer, log, record number and time. Both files come from the same log.</p>
          <ul className="twins">
            {data.same_records.items.map((r) => (
              <li key={r.a.event_key + r.b.event_key}>
                <span className="label">{r.a.time_utc && <Time at={r.a.time_utc} zone={a.timezone} />}</span>
                <span>{r.a.summary}</span>
                <small>
                  <EventLink event={r.a}>In {a.number}</EventLink>, <EventLink event={r.b}>in {b.number}</EventLink>
                </small>
              </li>
            ))}
          </ul>
          {data.same_records.total > data.same_records.items.length && (
            <p className="aside">
              The first {data.same_records.items.length} of {count(data.same_records.total)}.
            </p>
          )}
        </Part>
      )}
      {(Object.keys(sharedNames) as SharedBasis[]).map((basis) => {
        const items = data.shared.filter((s) => s.basis === basis)
        if (!items.length) return null
        return (
          <Part key={basis} title={sharedNames[basis].name} count={items.length}>
            <p className="aside">{sharedNames[basis].meaning}</p>
            <div className="table-wrap plain-rows">
              <table>
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>In {a.number}</th>
                    <th>In {b.number}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((s) => {
                    const Icon = kindIcons[s.kind]
                    return (
                      <tr key={`${s.a.seq}-${s.b.seq}`}>
                        <td>
                          <span className="with-icon">
                            <Icon size={15} aria-hidden /> {kindNames[s.kind]}
                          </span>
                        </td>
                        {([[a, s.a], [b, s.b]] as const).map(([c, e]) => (
                          <td key={c.id} className="wrap-anywhere">
                            <Link to={`/relationships?case=${c.id}&focus=${e.seq}&entity=${e.seq}`}>{e.name}</Link>
                            <br />
                            <small>
                              {plural(e.event_count, 'event')}
                              {e.first_at && (
                                <>
                                  , first <Time at={e.first_at} zone={a.timezone} />
                                </>
                              )}
                            </small>
                          </td>
                        ))}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </Part>
        )
      })}
      {data.shared_total > data.shared.length && (
        <p className="aside">
          The strongest {data.shared.length} of {count(data.shared_total)} shared names and identifiers.
        </p>
      )}
      <Kinds a={a} b={b} />
    </>
  )
}

const EventLink = ({ event, children }: { event: PlacedEvent; children: ReactNode }) => (
  <Link to={`/timeline?case=${event.case_id}&event=${event.evidence_id}:${event.seq}`}>{children}</Link>
)

const Part = ({ title, count: n, children }: { title: string; count: number; children: ReactNode }) => (
  <section className="part">
    <h2>
      {title} <span className="label">{count(n)}</span>
    </h2>
    {children}
  </section>
)

const Side = ({ side }: { side: ComparedCase }) => (
  <section>
    <h2>
      <Link to={`/investigations/${side.id}`}>
        {side.number}, {side.title}
      </Link>
    </h2>
    <p className="aside">
      {plural(side.event_count, 'event')}
      {side.first_at && (
        <>
          , from <Time at={side.first_at} zone={side.timezone} /> to <Time at={side.last_at!} zone={side.timezone} />
        </>
      )}
    </p>
  </section>
)

function Kinds({ a, b }: { a: ComparedCase; b: ComparedCase }) {
  const types = [...new Set([...Object.keys(a.types), ...Object.keys(b.types)])]
  if (!types.length) return null
  types.sort((x, y) => (b.types[y] ?? 0) + (a.types[y] ?? 0) - (b.types[x] ?? 0) - (a.types[x] ?? 0))
  return (
    <section className="part">
      <h2>Kinds of events</h2>
      <p className="aside">Different numbers can come from different logging settings, not from different behaviour.</p>
      <div className="table-wrap plain-rows">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th className="number">{a.number}</th>
              <th className="number">{b.number}</th>
            </tr>
          </thead>
          <tbody>
            {types.map((t) => (
              <tr key={t}>
                <td>{eventTypeName(t)}</td>
                <td className="number">{count(a.types[t] ?? 0)}</td>
                <td className="number">{count(b.types[t] ?? 0)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
