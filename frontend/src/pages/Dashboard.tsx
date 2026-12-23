import { ShieldAlert } from 'lucide-react'
import { Link } from 'react-router'
import { ActivityList } from '../components/ActivityList'
import { Empty, ErrorNotice, PriorityTag, StatusTag } from '../components/ui'
import { useAudit, useCases, useDashboard } from '../lib/api'
import { formatBytes, plural } from '../lib/format'

export function DashboardPage() {
  const summary = useDashboard()
  const cases = useCases()
  const recent = useAudit({ limit: '8' })
  const d = summary.data
  const active = cases.data?.filter((c) => c.status === 'open' || c.status === 'in_review') ?? []
  const damaged = d
    ? (d.integrity.mismatch ?? 0) + (d.integrity.missing ?? 0) + (d.integrity.error ?? 0)
    : 0

  return (
    <div className="page">
      <h1>Dashboard</h1>
      <ErrorNotice error={summary.error} />
      {d && (
        <p className="lede">
          {plural(active.length, 'active investigation')}, {plural(d.evidence_count, 'evidence file')},{' '}
          {formatBytes(d.evidence_bytes)} stored on this computer.
        </p>
      )}
      {d && (damaged > 0 || d.acquisition_hash_mismatches > 0) && (
        <section className="attention">
          <ShieldAlert size={22} aria-hidden />
          <div>
            <h2>Evidence needs attention</h2>
            <ul>
              {damaged > 0 && (
                <li>{plural(damaged, 'stored file')} failed the latest integrity check.</li>
              )}
              {d.acquisition_hash_mismatches > 0 && (
                <li>
                  {plural(d.acquisition_hash_mismatches, 'file')} differ from the acquisition report.
                </li>
              )}
            </ul>
            <Link to="/evidence">Open the evidence library</Link>
          </div>
        </section>
      )}
      <div className="columns">
        <section>
          <h2>Active investigations</h2>
          {cases.data && active.length === 0 && (
            <Empty title="No active investigations">
              <p>Create one, then add the evidence you want to examine.</p>
              <Link className="button primary" to="/investigations?new=1">
                New investigation
              </Link>
            </Empty>
          )}
          <ul className="case-list">
            {active.map((c) => (
              <li key={c.id}>
                <Link to={`/investigations/${c.id}`}>
                  <span className="label">{c.number}</span>
                  <strong>{c.title}</strong>
                  <span className="muted">{plural(c.evidence_count, 'evidence file')}</span>
                </Link>
                <StatusTag status={c.status} />
                <PriorityTag priority={c.priority} />
              </li>
            ))}
          </ul>
        </section>
        <section>
          <h2>Recent activity</h2>
          {recent.data && <ActivityList items={recent.data.items} links />}
        </section>
      </div>
    </div>
  )
}
