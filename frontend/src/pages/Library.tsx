import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { EvidenceTable } from '../components/EvidenceTable'
import { Inspector } from '../components/Inspector'
import { Pager } from '../components/Pager'
import { Empty, ErrorNotice, integrityLabels } from '../components/ui'
import { useLibrary } from '../lib/api'
import { formatNames } from '../lib/names'

const PAGE = 50

export function LibraryPage() {
  const [filters, setFilters] = useState({ q: '', format: '', integrity: '' })
  const [offset, setOffset] = useState(0)
  const [params, setParams] = useSearchParams()
  const active = Object.fromEntries(Object.entries(filters).filter(([, v]) => v.trim()))
  const { data, error } = useLibrary({ ...active, limit: String(PAGE), offset: String(offset) })
  const selected = data?.items.find((e) => e.id === params.get('evidence'))
  const set = (change: Partial<typeof filters>) => {
    setFilters({ ...filters, ...change })
    setOffset(0)
  }
  return (
    <div className={selected ? 'workspace with-inspector' : 'workspace'}>
      <div className="page">
        <h1>Evidence library</h1>
        <div className="filters">
          <input
            type="search"
            aria-label="Find evidence"
            placeholder="Find by file name, label or SHA-256"
            value={filters.q}
            onChange={(e) => set({ q: e.target.value })}
          />
          <select aria-label="Format" value={filters.format} onChange={(e) => set({ format: e.target.value })}>
            <option value="">Any format</option>
            {Object.entries(formatNames).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          <select
            aria-label="Integrity"
            value={filters.integrity}
            onChange={(e) => set({ integrity: e.target.value })}
          >
            <option value="">Any integrity</option>
            {Object.entries(integrityLabels).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
        </div>
        <ErrorNotice error={error} />
        {data?.total === 0 && (
          <Empty title={Object.keys(active).length ? 'No evidence matches' : 'The library is empty'}>
            <p>
              {Object.keys(active).length
                ? 'Try fewer filters.'
                : 'Evidence from every investigation is listed here once you add it.'}
            </p>
          </Empty>
        )}
        {!!data?.items.length && (
          <EvidenceTable
            items={data.items}
            selected={selected?.id ?? null}
            onSelect={(id) => setParams({ evidence: id }, { replace: true })}
          />
        )}
        {data && <Pager total={data.total} offset={offset} size={PAGE} onChange={setOffset} />}
      </div>
      {selected && (
        <Inspector
          key={selected.id}
          evidence={selected}
          showCase
          onClose={() => setParams({}, { replace: true })}
        />
      )}
    </div>
  )
}
