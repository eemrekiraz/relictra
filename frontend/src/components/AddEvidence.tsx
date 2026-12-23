import { useQueryClient } from '@tanstack/react-query'
import { Upload } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import {
  type Case,
  isActive,
  type Job,
  type Provenance,
  request,
  uploadFile,
  useJob,
} from '../lib/api'
import { formatBytes } from '../lib/format'
import { timeZones, withOffset } from '../lib/time'
import { Dialog, ErrorNotice, Field, Notice } from './ui'

interface Row {
  file: File
  state: 'waiting' | 'sending' | 'checking' | 'added' | 'failed'
  progress: number
  message?: string
}

const rowText = (row: Row) =>
  ({
    waiting: 'Waiting',
    sending: `Copying ${Math.round(row.progress * 100)}%`,
    checking: 'Verifying the copy',
    added: row.message ?? 'Added',
    failed: row.message ?? 'Failed',
  })[row.state]

export function AddEvidence({ case: c, onClose }: { case: Case; onClose: () => void }) {
  const client = useQueryClient()
  const [mode, setMode] = useState<'files' | 'path'>('files')
  const [rows, setRows] = useState<Row[]>([])
  const [path, setPath] = useState('')
  const [jobId, setJobId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const [dragging, setDragging] = useState(false)
  const picker = useRef<HTMLInputElement>(null)

  const [text, setText] = useState({
    source_description: '',
    acquired_by: '',
    acquisition_tool: '',
    expected_sha256: '',
    notes: '',
  })
  const [synthetic, setSynthetic] = useState(false)
  const [sourceZone, setSourceZone] = useState('')
  const [acquiredLocal, setAcquiredLocal] = useState('')
  const [acquiredZone, setAcquiredZone] = useState(c.timezone)

  const job = useJob(jobId).data
  const jobActive = jobId !== null && (!job || isActive(job))
  useEffect(() => {
    if (job && !isActive(job)) void client.invalidateQueries({ queryKey: ['evidence'] })
  }, [job?.status])

  const acquiredAt = acquiredLocal ? withOffset(acquiredLocal, acquiredZone) : null
  const acquiredInvalid = acquiredLocal !== '' && acquiredAt === null
  const hash = text.expected_sha256.trim()
  const hashInvalid = hash !== '' && !/^[0-9a-f]{64}$/i.test(hash)
  const pending = rows.filter((r) => r.state === 'waiting' || r.state === 'failed')
  const hashAmbiguous = hash !== '' && mode === 'files' && pending.length > 1
  const ready =
    !busy &&
    !jobActive &&
    !acquiredInvalid &&
    !hashInvalid &&
    !hashAmbiguous &&
    (mode === 'files' ? pending.length > 0 : path.trim() !== '')

  function provenance(): Provenance {
    const stated = Object.fromEntries(
      Object.entries(text)
        .map(([k, v]) => [k, v.trim()])
        .filter(([, v]) => v),
    )
    return {
      ...stated,
      ...(sourceZone && { source_timezone: sourceZone }),
      ...(acquiredAt && { acquired_at: acquiredAt }),
      synthetic,
    }
  }

  const addFiles = (files: FileList | null) =>
    files &&
    setRows((r) => [
      ...r,
      ...Array.from(files, (file): Row => ({ file, state: 'waiting', progress: 0 })),
    ])

  const update = (file: File, change: Partial<Row>) =>
    setRows((r) => r.map((row) => (row.file === file ? { ...row, ...change } : row)))

  async function start() {
    setError(null)
    setBusy(true)
    const stated = provenance()
    if (mode === 'path') {
      try {
        const created = await request<Job>('POST', `/cases/${c.id}/evidence/import-path`, {
          ...stated,
          path,
        })
        setJobId(created.id)
      } catch (e) {
        setError(e as Error)
      }
    } else {
      for (const { file } of pending) {
        update(file, { state: 'sending', progress: 0, message: undefined })
        try {
          const added = await uploadFile(c.id, file, stated, (progress) =>
            update(file, { progress, state: progress === 1 ? 'checking' : 'sending' }),
          )
          update(file, { state: 'added', message: `Added as ${added.label}` })
        } catch (e) {
          update(file, { state: 'failed', message: (e as Error).message })
        }
      }
      void client.invalidateQueries()
    }
    setBusy(false)
  }

  const bind = (key: keyof typeof text) => ({
    value: text[key],
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      setText({ ...text, [key]: e.target.value }),
  })
  const working = busy || jobActive

  return (
    <Dialog title={`Add evidence to ${c.number}`} onClose={working ? undefined : onClose}>
      <p>
        RELICTRA copies the file, compares the copy with what it read, and keeps it read-only. Your
        file is not changed.
      </p>
      <div className="segmented" role="group" aria-label="Where the evidence is">
        <button type="button" aria-pressed={mode === 'files'} disabled={working} onClick={() => setMode('files')}>
          Choose files
        </button>
        <button type="button" aria-pressed={mode === 'path'} disabled={working} onClick={() => setMode('path')}>
          Path on this computer
        </button>
      </div>

      {mode === 'files' ? (
        <>
          <button
            type="button"
            className={dragging ? 'drop drop-active' : 'drop'}
            disabled={working}
            onClick={() => picker.current?.click()}
            onDragOver={(e) => {
              e.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault()
              setDragging(false)
              addFiles(e.dataTransfer.files)
            }}
          >
            <Upload size={20} aria-hidden />
            <span>Drop files here or choose them</span>
            <small>For disk images, the path option is faster and shows full progress.</small>
          </button>
          <input
            ref={picker}
            type="file"
            multiple
            hidden
            data-testid="file-picker"
            onChange={(e) => {
              addFiles(e.target.files)
              e.target.value = ''
            }}
          />
          {rows.length > 0 && (
            <ul className="transfer" aria-live="polite">
              {rows.map((row, i) => (
                <li key={i} className={`transfer-${row.state}`}>
                  <span className="filename">{row.file.name}</span>
                  <span>{formatBytes(row.file.size)}</span>
                  <span className="transfer-state">{rowText(row)}</span>
                  {row.state === 'sending' && <progress value={row.progress} />}
                </li>
              ))}
            </ul>
          )}
        </>
      ) : (
        <Field
          label="Full path of the file"
          hint="One file at a time. The path is recorded with the evidence."
        >
          <input
            className="mono"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="D:\Images\workstation.E01"
            disabled={working}
          />
        </Field>
      )}

      {mode === 'path' && job && (
        <div aria-live="polite">
          {isActive(job) && (
            <div className="job">
              <progress value={job.bytes_done} max={job.bytes_total || 1} />
              <span>
                {job.bytes_done < job.bytes_total / 2 ? 'Copying' : 'Verifying the copy'},{' '}
                {Math.floor((job.bytes_done / (job.bytes_total || 1)) * 100)}%
              </span>
              <button type="button" onClick={() => void request('POST', `/jobs/${job.id}/cancel`).catch(setError)}>
                Cancel import
              </button>
            </div>
          )}
          {job.status === 'succeeded' && <Notice tone="info">The file was added and verified.</Notice>}
          {job.error && <Notice tone="bad">{job.error}</Notice>}
        </div>
      )}

      <details className="provenance">
        <summary>Where the evidence came from</summary>
        <p>Leave out what you do not know. RELICTRA records it as not stated and never guesses.</p>
        <div className="form">
          <Field label="Source">
            <input {...bind('source_description')} maxLength={2000} placeholder="Reception PC, serial 5CD…" />
          </Field>
          <div className="form-row">
            <Field label="Acquired by">
              <input {...bind('acquired_by')} maxLength={100} />
            </Field>
            <Field label="Acquisition tool">
              <input {...bind('acquisition_tool')} maxLength={200} placeholder="FTK Imager 4.7" />
            </Field>
          </div>
          <div className="form-row">
            <Field
              label="Acquired at"
              error={acquiredInvalid ? 'That time does not exist in this zone.' : undefined}
              hint={acquiredAt && <>Recorded as {acquiredAt}</>}
            >
              <input
                type="datetime-local"
                step={1}
                value={acquiredLocal}
                onChange={(e) => setAcquiredLocal(e.target.value)}
              />
            </Field>
            <Field label="Zone of that time">
              <select value={acquiredZone} onChange={(e) => setAcquiredZone(e.target.value)}>
                {timeZones.map((z) => (
                  <option key={z}>{z}</option>
                ))}
              </select>
            </Field>
          </div>
          <Field
            label="Clock zone of the source device"
            hint="Needed later to read local timestamps correctly."
          >
            <select value={sourceZone} onChange={(e) => setSourceZone(e.target.value)}>
              <option value="">Not known</option>
              {timeZones.map((z) => (
                <option key={z}>{z}</option>
              ))}
            </select>
          </Field>
          <Field
            label="SHA-256 from the acquisition report"
            error={
              hashInvalid
                ? 'A SHA-256 value has 64 hexadecimal characters.'
                : hashAmbiguous
                  ? 'This value belongs to one file. Add that file on its own.'
                  : undefined
            }
            hint="RELICTRA compares it with the file you add."
          >
            <input className="mono" {...bind('expected_sha256')} spellCheck={false} />
          </Field>
          <Field label="Notes">
            <textarea {...bind('notes')} rows={2} maxLength={10000} />
          </Field>
        </div>
      </details>
      <label className="checkbox">
        <input type="checkbox" checked={synthetic} onChange={(e) => setSynthetic(e.target.checked)} />
        This is synthetic test data, not real evidence
      </label>

      <ErrorNotice error={error} />
      <div className="form-actions">
        <button type="button" onClick={onClose} disabled={working}>
          Close
        </button>
        <button type="button" className="primary" disabled={!ready} onClick={() => void start()}>
          {working ? 'Adding evidence' : 'Add evidence'}
        </button>
      </div>
    </Dialog>
  )
}
