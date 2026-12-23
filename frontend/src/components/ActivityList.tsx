import { Link } from 'react-router'
import type { AuditEntry } from '../lib/api'
import { describeEntry, isAlarming } from '../lib/names'
import { Time } from './ui'

export function ActivityList({
  items,
  zone,
  hashes = false,
  links = false,
}: {
  items: AuditEntry[]
  zone?: string
  hashes?: boolean
  links?: boolean
}) {
  return (
    <ol className="activity">
      {items.map((e) => (
        <li key={e.seq} className={isAlarming(e) ? 'alarming' : undefined}>
          <Time at={e.at} zone={zone} />
          <div>
            <p>
              {links && e.case_id ? (
                <Link to={`/investigations/${e.case_id}${e.evidence_id ? `?evidence=${e.evidence_id}` : ''}`}>
                  {describeEntry(e)}
                </Link>
              ) : (
                describeEntry(e)
              )}
            </p>
            <small>
              {e.actor}
              {hashes && (
                <>
                  , signed in as {e.os_account}, entry {e.seq}{' '}
                  <code title={e.entry_hash}>{e.entry_hash.slice(0, 16)}</code>
                </>
              )}
            </small>
          </div>
        </li>
      ))}
    </ol>
  )
}
