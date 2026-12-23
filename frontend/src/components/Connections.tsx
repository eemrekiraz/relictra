import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import type { Connection } from '../lib/api'
import { plural } from '../lib/format'
import { basisNames, ruleNames } from '../lib/names'
import { formatTime } from '../lib/time'
import { CitedEvents } from './CitedEvents'
import { Pager } from './Pager'
import { Empty } from './ui'

export const PAGE = 100

export function Period({ first, last, zone }: { first: string | null; last: string | null; zone: string }) {
  if (!first || !last) return <>Not known</>
  return first === last ? (
    <>{formatTime(first, zone)}</>
  ) : (
    <>
      {formatTime(first, zone)} to {formatTime(last, zone)}
    </>
  )
}

export function ConnectionList({
  data,
  rule,
  offset,
  zone,
  selected,
  onSelect,
  onRule,
  onOffset,
  children,
}: {
  data: { items: Connection[]; total: number; rules: Record<string, number> } | undefined
  rule: string
  offset: number
  zone: string
  selected: number | null
  onSelect: (seq: number) => void
  onRule: (rule: string) => void
  onOffset: (offset: number) => void
  /** Shown when no rule matched. */
  children?: ReactNode
}) {
  if (!data) return null
  if (Object.keys(data.rules).length === 0)
    return children ?? (
      <Empty title="No events are linked">
        <p>None of the rules matched. That says something about these records only, not about what happened.</p>
      </Empty>
    )
  return (
    <>
      <div className="filters">
        <select aria-label="Rule" value={rule} onChange={(e) => onRule(e.target.value)}>
          <option value="">Every rule</option>
          {Object.keys(ruleNames)
            .filter((r) => data.rules[r])
            .map((r) => (
              <option key={r} value={r}>
                {ruleNames[r]} ({data.rules[r]!.toLocaleString('en-US')})
              </option>
            ))}
        </select>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Starts</th>
              <th>What the records show</th>
              <th>Link</th>
              <th className="number">Events</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((x) => (
              <tr key={x.seq} className={x.seq === selected ? 'selected' : undefined} onClick={() => onSelect(x.seq)}>
                <td className="nowrap">{x.first_at ? formatTime(x.first_at, zone).slice(0, 19) : 'Not known'}</td>
                <td>
                  <button type="button" className="row-link">
                    <span className="label">{ruleNames[x.rule]}</span>
                    <span className="clamp">{x.title}</span>
                  </button>
                </td>
                <td>
                  <span className={`tag basis-${x.basis}`}>{basisNames[x.basis]}</span>
                </td>
                <td className="number">{x.event_count.toLocaleString('en-US')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager total={data.total} offset={offset} size={PAGE} onChange={onOffset} />
    </>
  )
}

export function ConnectionInspector({
  caseId,
  connection: x,
  zone,
  onClose,
}: {
  caseId: string
  connection: Connection
  zone: string
  onClose: () => void
}) {
  return (
    <aside className="inspector" aria-label="Linked events">
      <header>
        <div>
          <span className="label">{ruleNames[x.rule]}</span>
          <h2 className="filename">{x.title}</h2>
        </div>
        <button type="button" className="icon-button" aria-label="Close details" onClick={onClose}>
          <X size={18} />
        </button>
      </header>
      <span className={`tag basis-${x.basis}`}>{basisNames[x.basis]}</span>
      <section>
        <h3>Why these belong together</h3>
        <p>{x.explanation}</p>
      </section>
      <section>
        <h3>{plural(x.event_count, 'event')}</h3>
        <CitedEvents caseId={caseId} owner="connection" seq={x.seq} zone={zone} />
      </section>
    </aside>
  )
}
