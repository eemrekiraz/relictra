import { type ReactNode, useState } from 'react'
import { type Claim, type ClaimKind, type ClaimRecord, type Inquiry, request, useChange } from '../lib/api'
import { plural } from '../lib/format'
import { confidenceNames, givenReasons, verdictNames } from '../lib/names'
import { formatTime } from '../lib/time'
import { Counted } from './Counted'
import { ErrorNotice, Notice, SyntheticTag } from './ui'

interface Props {
  inquiry: Inquiry
  zone: string
  locked: boolean
  selected: string | null
  onRecord: (value: string) => void
  onFollowUp?: (question: string) => void
}

/**
 * The parts of an answer, kept apart by how much stands behind them: what records state, what they
 * may mean, explanations that compete, and what no record supports.
 */
export function Findings(props: Props) {
  const { inquiry } = props
  const of = (kind: ClaimKind) => inquiry.claims.filter((c) => c.kind === kind)
  const claims = (kind: ClaimKind) => of(kind).map((c) => <Statement key={c.seq} claim={c} {...props} />)
  const hypotheses = of('hypothesis')
  const synthetic = Object.values(inquiry.evidence).some((e) => e.synthetic)
  return (
    <>
      {synthetic && (
        <p className="with-icon aside">
          <SyntheticTag /> Some of the events given to the model are made-up test data.
        </p>
      )}
      <div className={`verdict verdict-${inquiry.answerable}`}>
        {inquiry.answerable !== 'yes' && (
          <p>
            <strong>
              {inquiry.answerable === 'no'
                ? 'The events given to the model do not answer this question.'
                : 'The events given to the model answer this only in part.'}
            </strong>
          </p>
        )}
        <ul className="claims">{claims('answer')}</ul>
        <p className="aside">
          The model read {inquiry.given_count.toLocaleString('en-US')} of{' '}
          {plural(inquiry.event_count, 'event')}.
          {inquiry.given_count < inquiry.event_count && ' What it was not given, it cannot have considered.'}
        </p>
      </div>

      <Counted inquiry={inquiry} zone={props.zone} selected={props.selected} onRecord={props.onRecord} />
      <Part title="What the records state" kind="observation" of={of}>
        <ul className="claims">{claims('observation')}</ul>
      </Part>
      <Part title="What it may mean" kind="interpretation" of={of}>
        <ul className="claims">{claims('interpretation')}</ul>
      </Part>
      <Part title="Competing explanations" kind="hypothesis" of={of}>
        {hypotheses.length === 1 && (
          <Notice tone="warn">
            The model offered only one explanation. Look for others before you lean on it.
          </Notice>
        )}
        <ul className="claims hypotheses">{claims('hypothesis')}</ul>
      </Part>
      <Part title="Possible, but no record confirms it" kind="unverified" of={of}>
        <ul className="claims">{claims('unverified')}</ul>
      </Part>
      <Part title="Evidence that would help, according to the model" kind="missing" of={of}>
        <ul className="claims">{claims('missing')}</ul>
      </Part>
      {props.onFollowUp && of('follow_up').length > 0 && (
        <section>
          <h3>Questions to ask next</h3>
          <ul className="starters">
            {of('follow_up').map((c) => (
              <li key={c.seq}>
                <button type="button" className="quiet" onClick={() => props.onFollowUp!(c.text)}>
                  {c.text}
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
      <Behind inquiry={inquiry} />
    </>
  )
}

function Part({
  title,
  kind,
  of,
  children,
}: {
  title: string
  kind: ClaimKind
  of: (kind: ClaimKind) => Claim[]
  children: ReactNode
}) {
  if (of(kind).length === 0) return null
  return (
    <section>
      <h3>{title}</h3>
      {children}
    </section>
  )
}

function Statement({ claim, ...props }: { claim: Claim } & Props) {
  const supports = claim.records.filter((r) => r.stance === 'supports')
  const against = claim.records.filter((r) => r.stance === 'against')
  const explains = claim.kind === 'hypothesis' || claim.kind === 'interpretation'
  return (
    <li className={claim.review ? `claim claim-${claim.review}` : 'claim'}>
      {claim.title && <h4>{claim.title}</h4>}
      <p>{claim.text}</p>
      {claim.confidence && (
        <p className="confidence">
          <span className={`tag confidence-${claim.confidence}`}>{confidenceNames[claim.confidence]}</span>
          {claim.stated_confidence !== claim.confidence && (
            <small>The model said {claim.stated_confidence}. RELICTRA lowered it.</small>
          )}
        </p>
      )}
      {claim.notes.map((note) => (
        <small key={note} className="claim-note">
          {note}
        </small>
      ))}
      {supports.length > 0 && <Records title={explains ? 'For' : undefined} records={supports} {...props} />}
      {explains &&
        (against.length > 0 ? (
          <Records title="Against" records={against} {...props} />
        ) : (
          <small className="claim-note">The model named no record that speaks against it.</small>
        ))}
      {supports.length > 0 && claim.kind !== 'unverified' && (
        <Review claim={claim} inquiryId={props.inquiry.id} locked={props.locked} />
      )}
    </li>
  )
}

function Records({
  title,
  records,
  inquiry,
  zone,
  selected,
  onRecord,
}: { title?: string; records: ClaimRecord[] } & Props) {
  return (
    <div className="records">
      {title && <span className="label">{title}</span>}
      <ul>
        {records.map((r) => {
          const event = inquiry.events[r.event_key]
          if (!event)
            return (
              <li key={r.label}>
                <small>{r.label}: this event is no longer among the extracted events.</small>
              </li>
            )
          const address = `${event.evidence_id}:${event.seq}`
          return (
            <li key={r.label}>
              <button
                type="button"
                className="record-link"
                aria-pressed={selected === address}
                onClick={() => onRecord(address)}
              >
                <strong>{r.label}</strong>
                <span className="when">{event.time_utc ? formatTime(event.time_utc, zone) : 'time not known'}</span>
                <span className="what">
                  {event.summary}
                  {event.user_name && !event.summary.includes(event.user_name) && <em>Account: {event.user_name}</em>}
                </span>
                <small>
                  {inquiry.evidence[event.evidence_id]?.label}, {event.locator}
                </small>
              </button>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/** The model never decides. A statement counts only once an analyst has read its records. */
function Review({ claim, inquiryId, locked }: { claim: Claim; inquiryId: string; locked: boolean }) {
  const [note, setNote] = useState<string | null>(null)
  const change = useChange((body: { decision: Claim['review']; note?: string }) =>
    request<Claim>('PUT', `/inquiries/${inquiryId}/claims/${claim.seq}/review`, body),
  )
  if (!claim.review)
    return locked ? null : (
      <div className="review">
        <button type="button" disabled={change.isPending} onClick={() => change.mutate({ decision: 'accepted' })}>
          Accept
        </button>
        <button type="button" disabled={change.isPending} onClick={() => change.mutate({ decision: 'dismissed' })}>
          Dismiss
        </button>
        <ErrorNotice error={change.error} />
      </div>
    )
  return (
    <div className="review">
      <span className="label">
        {claim.review === 'accepted' ? 'Accepted' : 'Dismissed'} by {claim.reviewed_by}
        {claim.review_note && `: ${claim.review_note}`}
      </span>
      {!locked && (
        <>
          <button type="button" className="quiet" onClick={() => setNote(note === null ? claim.review_note : null)}>
            {note === null ? (claim.review_note ? 'Edit note' : 'Add a note') : 'Close'}
          </button>
          <button type="button" className="quiet" disabled={change.isPending} onClick={() => change.mutate({ decision: null })}>
            Undo
          </button>
        </>
      )}
      {note !== null && !locked && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            change.mutate({ decision: claim.review, note }, { onSuccess: () => setNote(null) })
          }}
        >
          <input
            aria-label="Why you decided this"
            autoFocus
            maxLength={2000}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <button type="submit" disabled={change.isPending}>
            Save note
          </button>
        </form>
      )}
      <ErrorNotice error={change.error} />
    </div>
  )
}

/** Everything needed to judge the answer itself: what was refused, and what the model saw. */
function Behind({ inquiry }: { inquiry: Inquiry }) {
  const { refused } = inquiry
  return (
    <div className="behind">
      {refused.length > 0 && (
        <details>
          <summary className="has-refused">
            {plural(refused.length, 'statement')} of the model {refused.length === 1 ? 'was' : 'were'} refused
          </summary>
          <p className="aside">
            They named no record, or one the model was never given. They are listed so that you can see how reliable
            this answer is. Do not use them.
          </p>
          <ul className="issues">
            {refused.map((r, i) => (
              <li key={i}>
                <strong>{r.reason}</strong>
                <span>
                  <del>{r.text || 'No text'}</del>
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {inquiry.second_look.length > 0 && (
        <details>
          <summary>The second look at {plural(inquiry.second_look.length, 'statement')}</summary>
          <p className="aside">
            The model compared each statement with the events it named for it, one at a time. This only lowers a
            statement. It is no proof, because the model can be wrong here too.
          </p>
          <ul className="issues">
            {inquiry.second_look.map((s, i) => (
              <li key={i}>
                <strong>{verdictNames[s.verdict ?? 'missing']}</strong>
                <span>
                  {s.text}
                  {s.why && <em> {s.why}</em>}
                  {s.instead_of && (
                    <small>
                      Written once more, because a fault was found in the first answer: <del>{s.instead_of}</del>
                    </small>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      <details>
        <summary>What the model was given</summary>
        <p className="aside">
          {inquiry.engine}, model {inquiry.model}, <code>{inquiry.model_digest.slice(0, 16)}</code>. Each event is
          shown as the model read it, with the reason it was chosen.
        </p>
        <ol className="issues given">
          {inquiry.given.map((g) => (
            <li key={g.event_key}>
              <strong>{givenReasons[g.reason] ?? g.reason}</strong>
              <span>{g.text}</span>
            </li>
          ))}
        </ol>
      </details>
    </div>
  )
}
