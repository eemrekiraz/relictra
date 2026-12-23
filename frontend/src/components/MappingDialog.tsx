import { useEffect, useState } from 'react'
import { type Evidence, type Mapping, type ReadAs, useFields } from '../lib/api'
import { timeZones } from '../lib/time'
import { Dialog, ErrorNotice, Field, Notice } from './ui'

const presets: [string, string][] = [
  ['iso', '2026-01-31 14:05:00 (ISO 8601)'],
  ['%d.%m.%Y %H:%M:%S', '31.01.2026 14:05:00'],
  ['%d.%m.%Y %H:%M', '31.01.2026 14:05'],
  ['%d/%m/%Y %H:%M:%S', '31/01/2026 14:05:00, day first'],
  ['%m/%d/%Y %H:%M:%S', '01/31/2026 14:05:00, month first'],
  ['%m/%d/%Y %I:%M:%S %p', '01/31/2026 02:05:00 PM'],
  ['epoch_s', 'Seconds since 1970'],
  ['epoch_ms', 'Milliseconds since 1970'],
  ['epoch_us', 'Microseconds since 1970'],
]
const CUSTOM = 'custom'

const roles: [keyof Mapping, string][] = [
  ['type_column', 'Kind of event'],
  ['summary_column', 'Description'],
  ['user_column', 'User'],
  ['computer_column', 'Computer'],
]

export function MappingDialog({
  evidence: e,
  previous,
  pending,
  error,
  onSubmit,
  onClose,
}: {
  evidence: Evidence
  previous?: Mapping
  pending: boolean
  error: Error | null
  onSubmit: (mapping: Mapping) => void
  onClose: () => void
}) {
  const [readAs, setReadAs] = useState<ReadAs>(
    previous?.read_as ?? (e.format === 'unknown' ? 'csv' : (e.format as ReadAs)),
  )
  const [encoding, setEncoding] = useState(previous?.encoding ?? 'auto')
  const fields = useFields(e.id, readAs, encoding)
  const [m, setM] = useState<Mapping>({})
  const [custom, setCustom] = useState(false)

  useEffect(() => {
    if (!fields.data) return
    const stated = Object.fromEntries(
      Object.entries(fields.data.suggestion).filter(([, v]) => v),
    ) as Mapping
    const next = previous ?? { ...stated, time_zone: e.source_timezone ?? undefined }
    setM(next)
    setCustom(!!next.time_format && !presets.some(([id]) => id === next.time_format))
  }, [fields.data])

  const set = (key: keyof Mapping, value: string) => setM({ ...m, [key]: value || undefined })
  const epoch = m.time_format?.startsWith('epoch')
  const timeUnclear = !!m.time_column && !m.time_format
  const columns = fields.data?.columns ?? []

  return (
    <Dialog title={`Read events from ${e.label}`} onClose={onClose}>
      <p>
        Check which field means what. RELICTRA fills in a guess only where the values leave one reading.
      </p>
      <div className="form">
        <div className="form-row">
          <Field label="Read the file as">
            <select value={readAs} onChange={(ev) => setReadAs(ev.target.value as ReadAs)}>
              <option value="csv">CSV, one record per row</option>
              <option value="jsonl">JSON Lines</option>
              <option value="json">JSON document</option>
            </select>
          </Field>
          <Field label="Text encoding">
            <select value={encoding} onChange={(ev) => setEncoding(ev.target.value)}>
              <option value="auto">Detect UTF-8 or UTF-16</option>
              <option value="utf-8">UTF-8</option>
              <option value="utf-16">UTF-16</option>
              <option value="cp1254">Windows Turkish (1254)</option>
              <option value="cp1252">Windows Western (1252)</option>
            </select>
          </Field>
        </div>
        <ErrorNotice error={fields.error} />
        {fields.data && (
          <>
            <div className="sample" tabIndex={0} aria-label="First records">
              <table>
                <thead>
                  <tr>
                    {columns.map((c) => (
                      <th key={c}>{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {fields.data.rows.slice(0, 4).map((row, i) => (
                    <tr key={i}>
                      {row.map((cell, j) => (
                        <td key={j}>{cell}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="form-row">
              <Field label="Time">
                <select value={m.time_column ?? ''} onChange={(ev) => set('time_column', ev.target.value)}>
                  <option value="">No time field</option>
                  {columns.map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
              </Field>
              <Field
                label="Written as"
                error={timeUnclear ? 'Choose one. The values fit more than one reading.' : undefined}
              >
                <select
                  value={custom ? CUSTOM : (m.time_format ?? '')}
                  disabled={!m.time_column}
                  onChange={(ev) => {
                    setCustom(ev.target.value === CUSTOM)
                    if (ev.target.value !== CUSTOM) set('time_format', ev.target.value)
                  }}
                >
                  <option value="">Choose a format</option>
                  {presets.map(([id, text]) => (
                    <option key={id} value={id}>
                      {text}
                    </option>
                  ))}
                  <option value={CUSTOM}>Another pattern</option>
                </select>
              </Field>
            </div>
            {custom && (
              <Field label="Time pattern" hint="For example %d.%m.%Y %H:%M:%S for 31.01.2026 14:05:00">
                <input
                  className="mono"
                  value={m.time_format ?? ''}
                  onChange={(ev) => set('time_format', ev.target.value)}
                />
              </Field>
            )}
            {m.time_column && !epoch && (
              <Field
                label="Zone of times without an offset"
                hint="Times that state their own offset keep it."
              >
                <select value={m.time_zone ?? ''} onChange={(ev) => set('time_zone', ev.target.value)}>
                  <option value="">Not known</option>
                  {timeZones.map((z) => (
                    <option key={z}>{z}</option>
                  ))}
                </select>
              </Field>
            )}
            {m.time_column && !epoch && !m.time_zone && (
              <Notice tone="warn">
                Without a zone, times that state no offset are kept as written but not placed in time.
              </Notice>
            )}
            <div className="form-row">
              {roles.map(([key, label]) => (
                <Field key={key} label={label}>
                  <select value={m[key] ?? ''} onChange={(ev) => set(key, ev.target.value)}>
                    <option value="">Not in this file</option>
                    {columns.map((c) => (
                      <option key={c}>{c}</option>
                    ))}
                  </select>
                </Field>
              ))}
            </div>
          </>
        )}
        <ErrorNotice error={error} />
        <div className="form-actions">
          <button
            type="button"
            className="primary"
            disabled={!fields.data || pending || timeUnclear}
            onClick={() => onSubmit({ ...m, read_as: readAs, encoding })}
          >
            Extract events
          </button>
        </div>
      </div>
    </Dialog>
  )
}
