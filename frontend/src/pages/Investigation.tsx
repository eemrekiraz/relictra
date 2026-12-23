import { ChartNoAxesGantt, FileText, Microscope, Radar, Plus, Waypoints } from 'lucide-react'
import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { ActivityList } from '../components/ActivityList'
import { AddEvidence } from '../components/AddEvidence'
import { CaseForm } from '../components/CaseForm'
import { EvidenceTable } from '../components/EvidenceTable'
import { Inspector } from '../components/Inspector'
import { Dialog, Empty, ErrorNotice, PriorityTag, statusLabels } from '../components/ui'
import {
  type Case,
  type CaseFields,
  type CaseStatus,
  request,
  useAudit,
  useCase,
  useCaseEvidence,
  useChange,
} from '../lib/api'

export function InvestigationPage() {
  const id = useParams().id!
  const [params, setParams] = useSearchParams()
  const { data: c, error } = useCase(id)
  const evidence = useCaseEvidence(id)
  const activity = useAudit({ case_id: id, limit: '200' })
  const [tab, setTab] = useState<'evidence' | 'activity'>('evidence')
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState(false)
  const update = useChange((fields: Partial<CaseFields & { status: CaseStatus }>) =>
    request<Case>('PATCH', `/cases/${id}`, fields),
  )

  if (error)
    return (
      <div className="page">
        <ErrorNotice error={error} />
        <Link to="/investigations">Back to investigations</Link>
      </div>
    )
  if (!c) return null

  const selected = evidence.data?.find((e) => e.id === params.get('evidence'))
  const locked = c.status === 'closed' || c.status === 'archived'
  const facts = [c.investigation_type, c.evidence_source, c.operating_system].filter(Boolean)

  return (
    <div className={selected ? 'workspace with-inspector' : 'workspace'}>
      <div className="page">
        <div className="page-head">
          <div>
            <span className="label">{c.number}</span>
            <h1>{c.title}</h1>
          </div>
          <div className="actions">
            <select
              aria-label="Status"
              value={c.status}
              disabled={update.isPending}
              onChange={(e) => update.mutate({ status: e.target.value as CaseStatus })}
            >
              {(Object.keys(statusLabels) as CaseStatus[]).map((s) => (
                <option key={s} value={s}>
                  {statusLabels[s]}
                </option>
              ))}
            </select>
            <button type="button" onClick={() => setEditing(true)}>
              Edit details
            </button>
            <button type="button" className="primary" disabled={locked} onClick={() => setAdding(true)}>
              <Plus size={16} aria-hidden /> Add evidence
            </button>
          </div>
        </div>
        <div className="case-facts">
          <PriorityTag priority={c.priority} />
          {facts.length > 0 && <span>{facts.join(', ')}</span>}
          <span>Times in {c.timezone}</span>
        </div>
        {c.description && <p className="description">{c.description}</p>}
        {evidence.data?.some((e) => e.event_count) && (
          <div className="actions explore">
            <Link className="button" to={`/timeline?case=${id}`}>
              <ChartNoAxesGantt size={16} aria-hidden /> Open timeline
            </Link>
            <Link className="button" to={`/relationships?case=${id}`}>
              <Waypoints size={16} aria-hidden /> Open relationships
            </Link>
            <Link className="button" to={`/unusual?case=${id}`}>
              <Radar size={16} aria-hidden /> Unusual activity
            </Link>
            <Link className="button" to={`/ai?case=${id}`}>
              <Microscope size={16} aria-hidden /> Ask the AI
            </Link>
            <Link className="button" to={`/reports?case=${id}`}>
              <FileText size={16} aria-hidden /> Make a report
            </Link>
          </div>
        )}
        {locked && (
          <p className="aside">
            This investigation is {statusLabels[c.status].toLowerCase()}. Set it to open to add evidence.
          </p>
        )}
        {!editing && <ErrorNotice error={update.error} />}

        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === 'evidence'} onClick={() => setTab('evidence')}>
            Evidence {evidence.data && <span>{evidence.data.length}</span>}
          </button>
          <button role="tab" aria-selected={tab === 'activity'} onClick={() => setTab('activity')}>
            Activity {activity.data && <span>{activity.data.total}</span>}
          </button>
        </div>

        {tab === 'evidence' && (
          <div role="tabpanel">
            <ErrorNotice error={evidence.error} />
            {evidence.data?.length === 0 && (
              <Empty title="No evidence yet">
                <p>Add event logs, exports or disk images. Each file is hashed as it comes in.</p>
              </Empty>
            )}
            {!!evidence.data?.length && (
              <EvidenceTable
                items={evidence.data}
                selected={selected?.id ?? null}
                zone={c.timezone}
                onSelect={(evidenceId) => setParams({ evidence: evidenceId }, { replace: true })}
              />
            )}
          </div>
        )}
        {tab === 'activity' && (
          <div role="tabpanel">
            <ErrorNotice error={activity.error} />
            {activity.data && <ActivityList items={activity.data.items} zone={c.timezone} />}
            {activity.data && activity.data.total > activity.data.items.length && (
              <p className="aside">
                Showing the latest {activity.data.items.length}. The activity log has all of them.
              </p>
            )}
          </div>
        )}
      </div>
      {selected && (
        <Inspector
          key={selected.id}
          evidence={selected}
          siblings={evidence.data}
          zone={c.timezone}
          onClose={() => setParams({}, { replace: true })}
        />
      )}
      {adding && <AddEvidence case={c} onClose={() => setAdding(false)} />}
      {editing && (
        <Dialog title="Edit details" onClose={() => setEditing(false)}>
          <CaseForm
            initial={c}
            action="Save changes"
            pending={update.isPending}
            error={update.error}
            onSubmit={(fields) => update.mutate(fields, { onSuccess: () => setEditing(false) })}
          />
        </Dialog>
      )}
    </div>
  )
}
