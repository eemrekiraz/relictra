import { Check, Copy, X } from 'lucide-react'
import { type ReactNode, useEffect, useId, useRef, useState } from 'react'
import type { CaseStatus, Evidence, Priority } from '../lib/api'
import { formatTime } from '../lib/time'

export function Notice({ tone, children }: { tone: 'bad' | 'warn' | 'info'; children: ReactNode }) {
  return (
    <div className={`notice notice-${tone}`} role={tone === 'bad' ? 'alert' : undefined}>
      {children}
    </div>
  )
}

export const ErrorNotice = ({ error }: { error: Error | null }) =>
  error ? <Notice tone="bad">{error.message}</Notice> : null

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children}
    </div>
  )
}

export const statusLabels: Record<CaseStatus, string> = {
  open: 'Open',
  in_review: 'In review',
  closed: 'Closed',
  archived: 'Archived',
}
export const priorityLabels: Record<Priority, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
}
export const integrityLabels: Record<Evidence['integrity_status'], string> = {
  verified: 'Hash verified',
  mismatch: 'Hash mismatch',
  missing: 'File missing',
  error: 'Unreadable',
}

export const StatusTag = ({ status }: { status: CaseStatus }) => (
  <span className={`tag status-${status}`}>{statusLabels[status]}</span>
)
export const PriorityTag = ({ priority }: { priority: Priority }) => (
  <span className={`tag priority-${priority}`}>{priorityLabels[priority]}</span>
)
export const IntegrityTag = ({ status }: { status: Evidence['integrity_status'] }) => (
  <span className={`tag integrity-${status}`}>{integrityLabels[status]}</span>
)
export const SyntheticTag = () => (
  <span className="tag synthetic" title="Marked as made-up test data by the analyst">
    Synthetic
  </span>
)

export function Time({ at, zone = 'UTC' }: { at: string; zone?: string }) {
  return (
    <time dateTime={at} title={formatTime(at)}>
      {formatTime(at, zone)}
    </time>
  )
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  useEffect(() => {
    if (state === 'idle') return
    const timer = setTimeout(() => setState('idle'), 1800)
    return () => clearTimeout(timer)
  }, [state])
  return (
    <button
      type="button"
      className="icon-button"
      aria-label={label}
      title={state === 'failed' ? 'Copying was blocked. Select the text instead.' : label}
      onClick={() =>
        navigator.clipboard.writeText(text).then(
          () => setState('copied'),
          () => setState('failed'),
        )
      }
    >
      {state === 'copied' ? <Check size={15} /> : state === 'failed' ? <X size={15} /> : <Copy size={15} />}
    </button>
  )
}

export function Dialog({
  title,
  onClose,
  children,
}: {
  title: string
  onClose?: () => void
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current!
    if (!dialog.open) dialog.showModal()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault()
        onClose?.()
      }}
    >
      <header>
        <h2 id={id}>{title}</h2>
        {onClose && (
          <button type="button" className="icon-button" aria-label="Close" onClick={onClose}>
            <X size={18} />
          </button>
        )}
      </header>
      {children}
    </dialog>
  )
}

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string
  hint?: ReactNode
  error?: string
  children: ReactNode
}) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {error ? <small className="field-error">{error}</small> : hint && <small>{hint}</small>}
    </label>
  )
}
