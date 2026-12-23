import { Link } from 'react-router'
import { useCitations } from '../lib/api'
import { formatTime } from '../lib/time'
import { ErrorNotice, SyntheticTag } from './ui'

/** The records a result rests on. Nothing is shown without them. */
export function CitedEvents({
  caseId,
  owner,
  seq,
  zone,
}: {
  caseId: string
  owner: 'relation' | 'connection'
  seq: number
  zone: string
}) {
  const { data, error } = useCitations(caseId, owner, seq)
  return (
    <>
      <ErrorNotice error={error} />
      <ol className="cited">
        {data?.items.map((e, i) => {
          const file = data.evidence[e.evidence_id]
          return (
            <li key={`${i}-${e.event_key}`}>
              <span className="label">
                {e.role && `${e.role}, `}
                {e.time_utc ? formatTime(e.time_utc, zone) : 'time not known'}
              </span>
              <Link to={`/evidence/${e.evidence_id}/events?event=${e.seq}`}>{e.summary}</Link>
              <small>
                {file?.label}, {e.locator} {file?.synthetic && <SyntheticTag />}
              </small>
            </li>
          )
        })}
      </ol>
      {data && data.total > data.items.length && (
        <small>
          Showing the first {data.items.length} of {data.total.toLocaleString('en-US')} events.
        </small>
      )}
    </>
  )
}
