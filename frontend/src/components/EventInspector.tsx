import { X } from 'lucide-react'
import { Link } from 'react-router'
import { useEvent, useEvidence } from '../lib/api'
import { basisText, eventTypeName } from '../lib/names'
import { formatTime } from '../lib/time'
import { MarkEvent } from './MarkEvent'
import { ErrorNotice, Notice, SyntheticTag } from './ui'

export function EventInspector({
  evidenceId,
  seq,
  zone,
  onClose,
  showFile = false,
}: {
  evidenceId: string
  seq: string
  zone: string
  onClose: () => void
  showFile?: boolean
}) {
  const file = useEvidence(evidenceId).data
  const { data: e, error } = useEvent(evidenceId, seq)
  const facts: [string, string | null | undefined][] = e
    ? [
        ['Where', e.locator],
        ['Record ID', e.record_id],
        ['Event ID', e.event_code],
        ['Provider', e.provider],
        ['Log', e.channel],
        ['Computer', e.computer],
        ['User', e.user_name],
        ['User SID', e.user_sid],
      ]
    : []
  return (
    <aside className="inspector" aria-label="Event details">
      <header>
        <div>
          <span className="label">{e ? eventTypeName(e.event_type) : 'Event'}</span>
          <h2 className="filename">{e?.summary}</h2>
        </div>
        <button type="button" className="icon-button" aria-label="Close details" onClick={onClose}>
          <X size={18} />
        </button>
      </header>
      <ErrorNotice error={error} />
      {e && (
        <>
          {e.duplicate_of !== null && (
            <Notice tone="warn">Same content as event {e.duplicate_of} in this file.</Notice>
          )}
          {file && <MarkEvent caseId={file.case_id} eventKey={e.event_key} />}
          <section>
            <h3>Time</h3>
            {e.time_utc ? (
              <p className="event-time">{formatTime(e.time_utc, zone)}</p>
            ) : (
              <Notice tone="warn">This event has no known place in time.</Notice>
            )}
            <dl>
              <div>
                <dt>As written</dt>
                <dd>
                  <code>{e.time_raw ?? 'Nothing'}</code>
                </dd>
              </div>
              {e.time_meaning && (
                <div>
                  <dt>Meaning</dt>
                  <dd>{e.time_meaning}</dd>
                </div>
              )}
            </dl>
            <p className="aside">
              {e.time_basis && basisText[e.time_basis]} {e.time_note}
            </p>
          </section>
          <section>
            <h3>Source</h3>
            {file && file.integrity_status !== 'verified' && (
              <Notice tone="bad">
                The stored file failed its latest integrity check. These events were read before that.
              </Notice>
            )}
            <dl>
              {showFile && file && (
                <div>
                  <dt>Evidence</dt>
                  <dd>
                    <Link to={`/evidence/${file.id}/events?event=${seq}`}>
                      {file.label}, {file.original_filename}
                    </Link>{' '}
                    {file.synthetic && <SyntheticTag />}
                  </dd>
                </div>
              )}
              {facts
                .filter(([, value]) => value)
                .map(([name, value]) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              {e.file && (
                <>
                  <div>
                    <dt>File inside</dt>
                    <dd>{e.file.path}</dd>
                  </div>
                  <div>
                    <dt>Its SHA-256</dt>
                    <dd>
                      <code>{e.file.sha256}</code>
                    </dd>
                  </div>
                </>
              )}
            </dl>
            {e.file?.note && <p className="aside">{e.file.note}</p>}
          </section>
          <section>
            <h3>Original record</h3>
            <pre className="hex record" tabIndex={0}>
              {JSON.stringify(e.payload, null, 2)}
            </pre>
          </section>
        </>
      )}
    </aside>
  )
}
