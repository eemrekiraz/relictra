import type { Evidence } from '../lib/api'
import { formatBytes } from '../lib/format'
import { formatNames } from '../lib/names'
import { Fingerprint } from './Fingerprint'
import { IntegrityTag, SyntheticTag, Time } from './ui'

export function EvidenceTable({
  items,
  selected,
  zone,
  onSelect,
}: {
  items: Evidence[]
  selected: string | null
  zone?: string
  onSelect: (id: string) => void
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Evidence</th>
            <th>Fingerprint</th>
            <th>Format</th>
            <th className="number">Size</th>
            <th className="number">Events</th>
            <th>Integrity</th>
            <th>Added</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.id} className={e.id === selected ? 'selected' : undefined} onClick={() => onSelect(e.id)}>
              <td>
                <button type="button" className="row-link" aria-pressed={e.id === selected}>
                  <span className="label">{e.label}</span>
                  <span className="filename">{e.original_filename}</span>
                </button>
                {e.synthetic && <SyntheticTag />}
              </td>
              <td>
                <Fingerprint sha256={e.sha256} />
              </td>
              <td>{formatNames[e.format] ?? e.format}</td>
              <td className="number">{formatBytes(e.size)}</td>
              <td className="number">{e.event_count?.toLocaleString('en-US') ?? <span className="muted">None yet</span>}</td>
              <td>
                <IntegrityTag status={e.integrity_status} />
                {e.acquisition_hash_match === false && (
                  <span className="tag integrity-mismatch">Differs from acquisition</span>
                )}
              </td>
              <td className="nowrap">
                <Time at={e.ingested_at} zone={zone} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
