import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { CaseForm } from '../components/CaseForm'
import { Dialog, Empty, ErrorNotice, PriorityTag, StatusTag, statusLabels, Time } from '../components/ui'
import { type Case, type CaseFields, type CaseStatus, request, useCases, useChange } from '../lib/api'

export function InvestigationsPage() {
  const [params, setParams] = useSearchParams()
  const [status, setStatus] = useState('')
  const [q, setQ] = useState('')
  const cases = useCases(status, q)
  const navigate = useNavigate()
  const create = useChange((fields: CaseFields) => request<Case>('POST', '/cases', fields))
  const creating = params.has('new')
  const filtered = status !== '' || q.trim() !== ''

  return (
    <div className="page">
      <div className="page-head">
        <h1>Investigations</h1>
        <button type="button" className="primary" onClick={() => setParams({ new: '1' })}>
          <Plus size={16} aria-hidden /> New investigation
        </button>
      </div>
      <div className="filters">
        <input
          type="search"
          aria-label="Find an investigation"
          placeholder="Find by name or number"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">Any status</option>
          {(Object.keys(statusLabels) as CaseStatus[]).map((s) => (
            <option key={s} value={s}>
              {statusLabels[s]}
            </option>
          ))}
        </select>
      </div>
      <ErrorNotice error={cases.error} />
      {cases.data?.length === 0 &&
        (filtered ? (
          <Empty title="No investigation matches">
            <p>Try another name or status.</p>
          </Empty>
        ) : (
          <Empty title="No investigations yet">
            <p>An investigation holds the evidence, its integrity record and everything done with it.</p>
          </Empty>
        ))}
      {!!cases.data?.length && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Investigation</th>
                <th>Status</th>
                <th>Priority</th>
                <th className="number">Evidence</th>
                <th>Created by</th>
                <th>Last changed</th>
              </tr>
            </thead>
            <tbody>
              {cases.data.map((c) => (
                <tr key={c.id} onClick={() => navigate(`/investigations/${c.id}`)}>
                  <td>
                    <Link className="row-link" to={`/investigations/${c.id}`} onClick={(e) => e.stopPropagation()}>
                      <span className="label">{c.number}</span>
                      <span className="filename">{c.title}</span>
                    </Link>
                  </td>
                  <td>
                    <StatusTag status={c.status} />
                  </td>
                  <td>
                    <PriorityTag priority={c.priority} />
                  </td>
                  <td className="number">{c.evidence_count}</td>
                  <td>{c.created_by}</td>
                  <td className="nowrap">
                    <Time at={c.updated_at} zone={c.timezone} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && (
        <Dialog title="New investigation" onClose={() => setParams({})}>
          <CaseForm
            action="Create investigation"
            pending={create.isPending}
            error={create.error}
            onSubmit={(fields) =>
              create.mutate(fields, { onSuccess: (c) => navigate(`/investigations/${c.id}`) })
            }
          />
        </Dialog>
      )}
    </div>
  )
}
