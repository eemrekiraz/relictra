import { useQueryClient } from '@tanstack/react-query'
import { ShieldCheck, X } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { type Evidence, isActive, type Job, request, useChange, useChecks, useJob, usePreview } from '../lib/api'
import { formatBytes, hexRows } from '../lib/format'
import { confidenceText, formatNames } from '../lib/names'
import { EventsSection } from './EventsSection'
import { Fingerprint } from './Fingerprint'
import { CopyButton, ErrorNotice, IntegrityTag, Notice, SyntheticTag, Time } from './ui'

const Fact = ({ name, children }: { name: string; children: ReactNode }) => (
  <div>
    <dt>{name}</dt>
    <dd>{children ?? <span className="unstated">Not stated</span>}</dd>
  </div>
)

const checkText = {
  match: 'Matches the recorded hash',
  mismatch: 'Does not match the recorded hash',
  missing: 'Stored file missing',
  error: 'Stored file could not be read',
}

export function Inspector({
  evidence: e,
  zone = 'UTC',
  siblings = [],
  showCase = false,
  onClose,
}: {
  evidence: Evidence
  zone?: string
  siblings?: Evidence[]
  showCase?: boolean
  onClose: () => void
}) {
  const client = useQueryClient()
  const checks = useChecks(e.id)
  const preview = usePreview(e.id)
  const [jobId, setJobId] = useState<string | null>(null)
  const job = useJob(jobId).data
  const verify = useChange(() => request<Job>('POST', `/evidence/${e.id}/verify`))
  const verifying = verify.isPending || (jobId !== null && (!job || isActive(job)))
  useEffect(() => {
    if (job && !isActive(job))
      void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'job' })
  }, [job?.status])

  const latest = checks.data?.[0]
  const changed = latest?.result === 'mismatch' ? latest.actual_sha256 : null
  const pastFailures = checks.data?.slice(1).filter((c) => c.result !== 'match').length ?? 0
  const original = siblings.find((s) => s.id === e.duplicate_of)

  return (
    <aside className="inspector" aria-label={`Details of ${e.label}`}>
      <header>
        <div>
          <span className="label">{e.label}</span>
          <h2 className="filename">{e.original_filename}</h2>
        </div>
        <button type="button" className="icon-button" aria-label="Close details" onClick={onClose}>
          <X size={18} />
        </button>
      </header>
      <div className="tags">
        <IntegrityTag status={e.integrity_status} />
        {e.synthetic && <SyntheticTag />}
      </div>

      <section>
        <Fingerprint sha256={e.sha256} against={changed ?? undefined} large />
        {changed && (
          <p className="legend">Recorded hash above the line, current hash below. Red bytes differ.</p>
        )}
        <div className="hash">
          <code>{e.sha256}</code>
          <CopyButton text={e.sha256} label="Copy SHA-256" />
        </div>
        {e.integrity_status === 'mismatch' && (
          <Notice tone="bad">
            The stored file no longer has the hash recorded when it was added. Do not rely on it. Add
            the evidence again from the source.
          </Notice>
        )}
        {e.integrity_status === 'missing' && (
          <Notice tone="bad">The stored file is gone. Add the evidence again from the source.</Notice>
        )}
        {e.integrity_status === 'verified' && pastFailures > 0 && (
          <Notice tone="warn">The latest check passed, but an earlier one failed. See the history.</Notice>
        )}
        {e.acquisition_hash_match === false && (
          <Notice tone="bad">
            This file does not have the SHA-256 from the acquisition report. It may be the wrong file,
            or it changed before it was added.
          </Notice>
        )}
        {e.acquisition_hash_match && (
          <Notice tone="info">When added, the file matched the SHA-256 from the acquisition report.</Notice>
        )}
        <button type="button" className="wide" disabled={verifying} onClick={() => verify.mutate(undefined, { onSuccess: (j) => setJobId(j.id) })}>
          <ShieldCheck size={16} aria-hidden /> {verifying ? 'Verifying' : 'Verify integrity now'}
        </button>
        {job && isActive(job) && <progress value={job.bytes_done} max={job.bytes_total || 1} />}
        <ErrorNotice error={verify.error} />
        {job?.error && <Notice tone="bad">{job.error}</Notice>}
      </section>

      <EventsSection evidence={e} zone={zone} />

      <section>
        <h3>Content</h3>
        <dl>
          <Fact name="Format">{formatNames[e.format] ?? e.format}</Fact>
          <Fact name="Size">
            {formatBytes(e.size)} ({e.size.toLocaleString('en-US')} bytes)
          </Fact>
          {e.duplicate_of && (
            <Fact name="Same content as">{original?.label ?? 'Another item in this investigation'}</Fact>
          )}
        </dl>
        <p className="aside">
          {confidenceText[e.format_confidence]} {e.format_note}
        </p>
        {preview.data?.hex && (
          <pre className="hex" tabIndex={0} aria-label="First bytes of the file">
            {hexRows(preview.data.hex)
              .map((r) => `${r.offset}  ${r.bytes.padEnd(47)}  ${r.text}`)
              .join('\n')}
          </pre>
        )}
      </section>

      <section>
        <h3>Origin, as stated</h3>
        <dl>
          <Fact name="Source">{e.source_description}</Fact>
          <Fact name="Acquired">
            {e.acquired_at && (
              <>
                <Time at={e.acquired_at} zone={zone} />
                <br />
                <small>Entered as {e.acquired_at_original}</small>
              </>
            )}
          </Fact>
          <Fact name="Acquired by">{e.acquired_by}</Fact>
          <Fact name="Acquisition tool">{e.acquisition_tool}</Fact>
          <Fact name="Device clock zone">{e.source_timezone}</Fact>
          <Fact name="Notes">{e.notes}</Fact>
        </dl>
      </section>

      <section>
        <h3>Recorded by RELICTRA</h3>
        <dl>
          {showCase && (
            <Fact name="Investigation">
              <Link to={`/investigations/${e.case_id}?evidence=${e.id}`}>Open the investigation</Link>
            </Fact>
          )}
          <Fact name="Added">
            <Time at={e.ingested_at} zone={zone} />
          </Fact>
          <Fact name="Added by">{e.ingested_by}</Fact>
          <Fact name="Method">{e.ingest_method === 'path' ? 'Copied from a path' : 'Chosen in the browser'}</Fact>
          {e.source_path && (
            <Fact name="Source path">
              <code>{e.source_path}</code>
            </Fact>
          )}
          <Fact name="File last modified">
            {e.source_modified_at && <Time at={e.source_modified_at} zone={zone} />}
          </Fact>
          <Fact name="Tool">{e.ingest_tool}</Fact>
        </dl>
      </section>

      <section>
        <h3>Integrity history</h3>
        <ErrorNotice error={checks.error} />
        <ol className="checks">
          {checks.data?.map((c) => (
            <li key={c.id} className={`check-${c.result}`}>
              <strong>{checkText[c.result]}</strong>
              <span>
                {{ ingest: 'When added', manual: 'Manual check', before_parsing: 'Before reading events' }[c.kind]} by {c.performed_by},{' '}
                <Time at={c.performed_at} zone={zone} />
              </span>
            </li>
          ))}
        </ol>
      </section>
    </aside>
  )
}
