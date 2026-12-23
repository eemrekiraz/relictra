import type { Inquiry } from '../lib/api'
import { plural } from '../lib/format'
import { eventTypeName } from '../lib/names'
import { formatTime } from '../lib/time'

interface Props {
  inquiry: Inquiry
  zone: string
  selected: string | null
  onRecord: (value: string) => void
}
type Kind = Inquiry['counted'][number]
const SHOWN = 8

/** Every different content of the kinds that fit the question. The model has no part in this list. */
export function Counted({ inquiry, ...props }: Props) {
  if (inquiry.counted.length === 0) return null
  return (
    <section aria-label="Counted in all events">
      <h3>Counted in all events</h3>
      <p className="aside">
        RELICTRA counted this itself in all {plural(inquiry.event_count, 'event')}. The model only chose the kinds of
        event. Compare its answer with this list.
      </p>
      {inquiry.counted.map((kind) => (
        <div key={kind.kind} className="counted">
          <h4>{eventTypeName(kind.kind)}</h4>
          <small>
            {plural(kind.total, 'event')}
            {kind.words.length > 0 && ` that hold ${kind.words.map((w) => `“${w}”`).join(' or ')}`},{' '}
            {kind.different.toLocaleString('en-US')} different
            {kind.items.length === 0 && '. Too many to list here. Ask about a name, a file or a time to narrow it down.'}
          </small>
          <Items items={kind.items.slice(0, SHOWN)} inquiry={inquiry} {...props} />
          {kind.items.length > SHOWN && (
            <details>
              <summary>{kind.items.length - SHOWN} more</summary>
              <Items items={kind.items.slice(SHOWN)} inquiry={inquiry} {...props} />
            </details>
          )}
        </div>
      ))}
    </section>
  )
}

function Items({ items, inquiry, zone, selected, onRecord }: { items: Kind['items'] } & Props) {
  if (items.length === 0) return null
  return (
    <div className="records">
      <ul>
        {items.map((item) => {
          const event = inquiry.events[item.key]
          const address = event && `${event.evidence_id}:${event.seq}`
          const at = (time: string | null) => (time ? formatTime(time, zone) : 'time not known')
          return (
            <li key={item.key}>
              <button
                type="button"
                className="record-link"
                disabled={!address}
                aria-pressed={!!address && selected === address}
                onClick={() => address && onRecord(address)}
              >
                <strong>{item.count.toLocaleString('en-US')}×</strong>
                <span className="when">{at(item.first)}</span>
                <span className="what">
                  {item.text}
                  {item.user && !item.text.includes(item.user) && <em>Account: {item.user}</em>}
                </span>
                {item.count > 1 && item.last && (
                  <small>
                    {item.times.length > 1 ? `Also ${item.times.slice(1).map(at).join(', ')}` : `Last ${at(item.last)}`}
                  </small>
                )}
              </button>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
