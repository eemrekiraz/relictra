import { Bookmark } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { type Mark, request, useCase, useChange, useMarks } from '../lib/api'
import { ErrorNotice } from './ui'

/** Picks an event for the report, with the analyst's reason. */
export function MarkEvent({ caseId, eventKey }: { caseId: string; eventKey: string }) {
  const c = useCase(caseId).data
  const { data, error } = useMarks(caseId)
  const [note, setNote] = useState<string | null>(null)
  const path = `/cases/${caseId}/marks/${eventKey}`
  const save = useChange((text: string) => request<Mark>('PUT', path, { note: text }))
  const remove = useChange(() => request('DELETE', path))
  if (!data || !c) return <ErrorNotice error={error} />
  const mark = data.find((m) => m.event_key === eventKey)
  const locked = c.status === 'closed' || c.status === 'archived'
  if (locked && !mark) return null
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate(note ?? '', { onSuccess: () => setNote(null) })
  }
  return (
    <div className="mark">
      {mark && note === null && (
        <p>
          <strong className="with-icon">
            <Bookmark size={15} aria-hidden /> Marked for the report
          </strong>
          {mark.note && <span>{mark.note}</span>}
        </p>
      )}
      {!locked &&
        (note !== null ? (
          <form onSubmit={submit}>
            <label className="field">
              <span>Why this event matters</span>
              <textarea autoFocus rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
            </label>
            <div className="actions">
              <button type="submit" className="primary" disabled={save.isPending}>
                {mark ? 'Save note' : 'Mark event'}
              </button>
              <button type="button" onClick={() => setNote(null)}>
                Cancel
              </button>
            </div>
          </form>
        ) : mark ? (
          <div className="actions">
            <button type="button" className="quiet" onClick={() => setNote(mark.note)}>
              Edit note
            </button>
            <button type="button" className="quiet" disabled={remove.isPending} onClick={() => remove.mutate(undefined)}>
              Unmark
            </button>
          </div>
        ) : (
          <button type="button" onClick={() => setNote('')}>
            <Bookmark size={15} aria-hidden /> Mark for the report
          </button>
        ))}
      <ErrorNotice error={save.error ?? remove.error} />
    </div>
  )
}
