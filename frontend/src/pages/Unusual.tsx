import { useSearchParams } from 'react-router'
import { AnalysisBar } from '../components/AnalysisBar'
import { CasePicker } from '../components/CasePicker'
import { ConnectionInspector, ConnectionList, PAGE } from '../components/Connections'
import { Empty, ErrorNotice } from '../components/ui'
import { useAnalysis, useCase, useConnections } from '../lib/api'

export function UnusualPage() {
  const [params, setParams] = useSearchParams()
  const caseId = params.get('case') ?? ''
  if (caseId) return <CaseUnusual key={caseId} caseId={caseId} />
  return (
    <div className="page">
      <h1>Unusual activity</h1>
      <CasePicker value="" onChange={(id) => setParams({ case: id })} />
    </div>
  )
}

function CaseUnusual({ caseId }: { caseId: string }) {
  const [params, setParams] = useSearchParams()
  const c = useCase(caseId)
  const zone = c.data?.timezone ?? 'UTC'
  const analysis = useAnalysis(caseId)
  const ready = !!analysis.data?.current
  const offset = Number(params.get('offset') ?? 0)
  const rule = params.get('rule') ?? ''
  const found = useConnections(
    caseId,
    { unusual: 'true', limit: String(PAGE), offset: String(offset), ...(rule && { rule }) },
    ready,
  )
  const chosen = found.data?.items.find((x) => String(x.seq) === params.get('link'))
  const set = (changes: Record<string, string | null>, replace = false) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key)
    setParams(next, { replace })
  }
  return (
    <div className={chosen ? 'workspace with-inspector' : 'workspace'}>
      <div className="page">
        <div className="page-head">
          <h1>Unusual activity</h1>
          <CasePicker value={caseId} onChange={(id) => setParams({ case: id })} />
        </div>
        <p className="lead">
          Fixed rules point at records worth a look. Each one has ordinary explanations too, and says which. Nothing
          here is a verdict.
        </p>
        <ErrorNotice error={c.error ?? analysis.error ?? found.error} />
        {analysis.data && <AnalysisBar caseId={caseId} state={analysis.data} zone={zone} />}
        {ready && (
          <ConnectionList
            data={found.data}
            rule={rule}
            offset={offset}
            zone={zone}
            selected={chosen?.seq ?? null}
            onSelect={(seq) => set({ link: String(seq) }, true)}
            onRule={(r) => set({ rule: r, offset: null, link: null })}
            onOffset={(o) => set({ offset: String(o), link: null })}
          >
            <Empty title="No rule found anything unusual">
              <p>
                That does not clear anybody. The rules know a small set of patterns, and only the events that were
                extracted.
              </p>
            </Empty>
          </ConnectionList>
        )}
      </div>
      {chosen && (
        <ConnectionInspector
          key={chosen.seq}
          caseId={caseId}
          connection={chosen}
          zone={zone}
          onClose={() => set({ link: null }, true)}
        />
      )}
    </div>
  )
}
