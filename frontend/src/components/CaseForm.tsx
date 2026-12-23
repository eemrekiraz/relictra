import { useState } from 'react'
import type { CaseFields, Priority } from '../lib/api'
import { timeZones } from '../lib/time'
import { ErrorNotice, Field, priorityLabels } from './ui'

const blank: CaseFields = {
  title: '',
  description: '',
  investigation_type: '',
  evidence_source: '',
  operating_system: '',
  priority: 'medium',
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
}

export function CaseForm({
  initial = blank,
  action,
  pending,
  error,
  onSubmit,
}: {
  initial?: CaseFields
  action: string
  pending: boolean
  error: Error | null
  onSubmit: (fields: CaseFields) => void
}) {
  const [fields, setFields] = useState<CaseFields>(() => ({
    title: initial.title,
    description: initial.description,
    investigation_type: initial.investigation_type,
    evidence_source: initial.evidence_source,
    operating_system: initial.operating_system,
    priority: initial.priority,
    timezone: initial.timezone,
  }))
  const bind = (key: keyof CaseFields) => ({
    value: fields[key],
    onChange: (
      e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>,
    ) => setFields({ ...fields, [key]: e.target.value }),
  })
  return (
    <form
      className="form"
      onSubmit={(e) => {
        e.preventDefault()
        onSubmit(fields)
      }}
    >
      <Field label="Case name">
        <input {...bind('title')} required maxLength={200} placeholder="Unauthorized file access" />
      </Field>
      <Field label="What needs to be established?">
        <textarea {...bind('description')} rows={3} maxLength={10000} />
      </Field>
      <div className="form-row">
        <Field label="Evidence source">
          <input {...bind('evidence_source')} maxLength={200} placeholder="Windows workstation" />
        </Field>
        <Field label="Operating system">
          <input {...bind('operating_system')} maxLength={100} placeholder="Windows 11" />
        </Field>
      </div>
      <div className="form-row">
        <Field label="Investigation type">
          <input {...bind('investigation_type')} maxLength={100} placeholder="Digital forensics" />
        </Field>
        <Field label="Priority">
          <select {...bind('priority')}>
            {(Object.keys(priorityLabels) as Priority[]).map((p) => (
              <option key={p} value={p}>
                {priorityLabels[p]}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Field
        label="Display time zone"
        hint="Times in this investigation are shown in this zone. They are always stored in UTC."
      >
        <select {...bind('timezone')}>
          {!timeZones.includes(fields.timezone) && <option>{fields.timezone}</option>}
          {timeZones.map((z) => (
            <option key={z}>{z}</option>
          ))}
        </select>
      </Field>
      <ErrorNotice error={error} />
      <div className="form-actions">
        <button className="primary" disabled={pending || !fields.title.trim()}>
          {action}
        </button>
      </div>
    </form>
  )
}
