import { useState } from 'react'
import { request, useChange } from '../lib/api'
import { Dialog, ErrorNotice, Field } from './ui'

export function AnalystForm({ current = '', action }: { current?: string; action: string }) {
  const [name, setName] = useState(current)
  const save = useChange((analyst_name: string) => request('PUT', '/settings', { analyst_name }))
  const trimmed = name.trim()
  return (
    <form
      className="form"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate(trimmed)
      }}
    >
      <Field
        label="Analyst name"
        hint="Written next to every action in the activity log. Past entries keep the name they were recorded under."
      >
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={100}
          autoFocus={!current}
          autoComplete="name"
        />
      </Field>
      <ErrorNotice error={save.error} />
      <div className="form-actions">
        <button className="primary" disabled={!trimmed || trimmed === current || save.isPending}>
          {action}
        </button>
      </div>
    </form>
  )
}

export function AnalystDialog() {
  return (
    <Dialog title="Who is working on this computer?">
      <p>
        RELICTRA records who did what, so it needs a name before the first investigation. It stays on
        this computer.
      </p>
      <AnalystForm action="Start working" />
    </Dialog>
  )
}
