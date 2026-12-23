import { X } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AnalysisBar } from '../components/AnalysisBar'
import { CasePicker } from '../components/CasePicker'
import { CitedEvents } from '../components/CitedEvents'
import { ConnectionInspector, ConnectionList, PAGE, Period } from '../components/Connections'
import { kindIcons, RelationMap } from '../components/RelationMap'
import { Empty, ErrorNotice } from '../components/ui'
import {
  type Entity,
  type EntityKind,
  type Graph,
  type Relation,
  useAnalysis,
  useCase,
  useConnections,
  useGraph,
} from '../lib/api'
import { plural } from '../lib/format'
import { kindNames } from '../lib/names'

export function RelationshipsPage() {
  const [params, setParams] = useSearchParams()
  const caseId = params.get('case') ?? ''
  if (caseId) return <CaseRelationships key={caseId} caseId={caseId} />
  return (
    <div className="page">
      <h1>Relationship graph</h1>
      <CasePicker value="" onChange={(id) => setParams({ case: id })} />
    </div>
  )
}

function CaseRelationships({ caseId }: { caseId: string }) {
  const [params, setParams] = useSearchParams()
  const linked = params.get('view') === 'linked'
  const c = useCase(caseId)
  const zone = c.data?.timezone ?? 'UTC'
  const analysis = useAnalysis(caseId)
  const ready = !!analysis.data?.current

  const query = new URLSearchParams([...params].filter(([k]) => ['focus', 'kind', 'built_in', 'q'].includes(k)))
  const graph = useGraph(caseId, query, ready && !linked)
  const offset = Number(params.get('offset') ?? 0)
  const rule = params.get('rule') ?? ''
  const connections = useConnections(
    caseId,
    { limit: String(PAGE), offset: String(offset), ...(rule && { rule }) },
    ready && linked,
  )
  const entity = !linked ? graph.data?.nodes.find((n) => String(n.seq) === params.get('entity')) : undefined
  const connection = linked ? connections.data?.items.find((x) => String(x.seq) === params.get('link')) : undefined

  const set = (changes: Record<string, string | null>, replace = false) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key)
    setParams(next, { replace })
  }

  return (
    <div className={entity || connection ? 'workspace with-inspector' : 'workspace'}>
      <div className="page relations-page">
        <div className="page-head">
          <h1>Relationship graph</h1>
          <CasePicker value={caseId} onChange={(id) => setParams({ case: id })} />
        </div>
        <ErrorNotice error={c.error ?? analysis.error ?? graph.error ?? connections.error} />
        {analysis.data && <AnalysisBar caseId={caseId} state={analysis.data} zone={zone} />}
        {ready && (
          <>
            <div className="tabs" role="tablist">
              <button type="button" role="tab" aria-selected={!linked} onClick={() => setParams({ case: caseId })}>
                Who and what <span>{analysis.data!.current!.entity_count.toLocaleString('en-US')}</span>
              </button>
              <button type="button" role="tab" aria-selected={linked} onClick={() => setParams({ case: caseId, view: 'linked' })}>
                Linked events <span>{analysis.data!.current!.connection_count.toLocaleString('en-US')}</span>
              </button>
            </div>
            {linked ? (
              <ConnectionList
                data={connections.data}
                rule={rule}
                offset={offset}
                zone={zone}
                selected={connection?.seq ?? null}
                onSelect={(seq) => set({ link: String(seq) }, true)}
                onRule={(r) => set({ rule: r, offset: null, link: null })}
                onOffset={(o) => set({ offset: String(o), link: null })}
              />
            ) : (
              graph.data && (
                <EntityMap
                  graph={graph.data}
                  params={params}
                  selected={entity?.seq ?? null}
                  set={set}
                />
              )
            )}
          </>
        )}
      </div>
      {entity && graph.data && (
        <EntityInspector
          key={`entity-${entity.seq}`}
          caseId={caseId}
          entity={entity}
          graph={graph.data}
          zone={zone}
          focused={params.get('focus') === String(entity.seq)}
          onFocus={(on) => set({ focus: on ? String(entity.seq) : null, q: null })}
          onSelect={(seq) => set({ entity: String(seq) }, true)}
          onClose={() => set({ entity: null }, true)}
        />
      )}
      {connection && (
        <ConnectionInspector
          key={`link-${connection.seq}`}
          caseId={caseId}
          connection={connection}
          zone={zone}
          onClose={() => set({ link: null }, true)}
        />
      )}
    </div>
  )
}

function EntityMap({
  graph,
  params,
  selected,
  set,
}: {
  graph: Graph
  params: URLSearchParams
  selected: number | null
  set: (changes: Record<string, string | null>, replace?: boolean) => void
}) {
  const [text, setText] = useState(params.get('q') ?? '')
  const names = new Map(graph.nodes.map((n) => [n.seq, n]))
  const builtIn = params.get('built_in') === 'true'
  const missing = graph.total - graph.nodes.length
  const select = (seq: number) => set({ entity: String(seq) }, true)
  return (
    <>
      <form
        className="filters"
        role="search"
        onSubmit={(e) => {
          e.preventDefault()
          set({ q: text.trim(), focus: null })
        }}
      >
        <input
          type="search"
          aria-label="Find an account, computer, file or address"
          placeholder="Find an account, computer, file or address"
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            if (!e.target.value) set({ q: null })
          }}
        />
        <button type="submit">Find</button>
        <select aria-label="Kind" value={params.get('kind') ?? ''} onChange={(e) => set({ kind: e.target.value })}>
          <option value="">Every kind</option>
          {(Object.keys(kindNames) as EntityKind[]).map((k) => (
            <option key={k} value={k}>
              {kindNames[k]}
            </option>
          ))}
        </select>
        <label className="checkbox">
          <input type="checkbox" checked={builtIn} onChange={(e) => set({ built_in: e.target.checked ? 'true' : null })} />
          Show Windows&rsquo; own accounts
        </label>
        {params.get('focus') && (
          <button type="button" onClick={() => set({ focus: null })}>
            Show the whole graph
          </button>
        )}
      </form>
      {graph.nodes.length === 0 ? (
        <Empty title={graph.total + graph.hidden_built_in ? 'Nothing to show with these filters' : 'No relations found'}>
          <p>
            {graph.hidden_built_in
              ? `${plural(graph.hidden_built_in, 'match', 'matches')} among Windows' own accounts, which are hidden.`
              : 'The events in this investigation do not name accounts, computers or files that the rules can relate.'}
          </p>
        </Empty>
      ) : (
        <>
          <RelationMap graph={graph} selected={selected} onSelect={select} />
          <p className="aside">
            {missing > 0 && `The ${graph.nodes.length} most connected of ${graph.total} are drawn. Search or choose a kind to reach the others. `}
            {graph.hidden_built_in > 0 && !builtIn && `${plural(graph.hidden_built_in, 'Windows account is', 'Windows accounts are')} hidden. `}
            Drag to move, Ctrl and the wheel to zoom.
          </p>
          <details className="as-text">
            <summary>The same relations as a list ({graph.relations.length})</summary>
            <ul>
              {graph.relations.map((r) => (
                <li key={r.seq}>
                  <button type="button" className="row-link" onClick={() => select(r.source)}>
                    <Sentence relation={r} names={names} />
                  </button>
                  <span className="label">{plural(r.event_count, 'event')}</span>
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </>
  )
}

function Sentence({ relation: r, names }: { relation: Relation; names: Map<number, Entity> }) {
  return (
    <span>
      <strong>{names.get(r.source)?.name}</strong> {r.verb} <strong>{names.get(r.target)?.name}</strong>
    </span>
  )
}

function EntityInspector({
  caseId,
  entity: e,
  graph,
  zone,
  focused,
  onFocus,
  onSelect,
  onClose,
}: {
  caseId: string
  entity: Entity
  graph: Graph
  zone: string
  focused: boolean
  onFocus: (on: boolean) => void
  onSelect: (seq: number) => void
  onClose: () => void
}) {
  const [open, setOpen] = useState<number | null>(null)
  const names = new Map(graph.nodes.map((n) => [n.seq, n]))
  const mine = graph.relations.filter((r) => r.source === e.seq || r.target === e.seq)
  const Icon = kindIcons[e.kind]
  return (
    <aside className="inspector" aria-label="Entity details">
      <header>
        <div>
          <span className="label with-icon">
            <Icon size={14} aria-hidden /> {kindNames[e.kind]}
          </span>
          <h2 className="filename">{e.name}</h2>
        </div>
        <button type="button" className="icon-button" aria-label="Close details" onClick={onClose}>
          <X size={18} />
        </button>
      </header>
      <div className="actions">
        <Link className="button" to={`/timeline?case=${caseId}&entity=${e.seq}`}>
          Show on the timeline
        </Link>
        <button type="button" onClick={() => onFocus(!focused)}>
          {focused ? 'Show the whole graph' : 'Only its relations'}
        </button>
      </div>
      <section>
        <dl>
          {e.identifier && e.identifier !== e.name && (
            <div>
              <dt>{e.kind === 'device' ? 'Serial number' : 'SID'}</dt>
              <dd>
                <code>{e.identifier}</code>
              </dd>
            </div>
          )}
          {e.names.length > 1 && (
            <div>
              <dt>Also written</dt>
              <dd>{e.names.slice(1).join(', ')}</dd>
            </div>
          )}
          <div>
            <dt>Seen</dt>
            <dd>
              <Period first={e.first_at} last={e.last_at} zone={zone} />
            </dd>
          </div>
          <div>
            <dt>Named in</dt>
            <dd>{plural(e.event_count, 'event')}</dd>
          </div>
        </dl>
        {e.kind === 'account' && !e.identifier && (
          <p className="aside">
            The records give only this name, no security identifier. A name alone does not prove that such an account exists.
          </p>
        )}
        {e.kind === 'account' && e.identifier === e.name && (
          <p className="aside">The records give no name for this identifier. It can belong to an account or to a group.</p>
        )}
      </section>
      <section>
        <h3>Relations in this view</h3>
        <p className="aside">Each one is stated in the records. Choose it to see them.</p>
        <ul className="relation-list">
          {mine.map((r) => {
            const other = r.source === e.seq ? r.target : r.source
            return (
              <li key={r.seq}>
                <button
                  type="button"
                  className="row-link"
                  aria-expanded={open === r.seq}
                  onClick={() => setOpen(open === r.seq ? null : r.seq)}
                >
                  <Sentence relation={r} names={names} />
                  <span className="label">{plural(r.event_count, 'event')}</span>
                </button>
                {open === r.seq && (
                  <>
                    <CitedEvents caseId={caseId} owner="relation" seq={r.seq} zone={zone} />
                    <button type="button" className="quiet" onClick={() => onSelect(other)}>
                      Go to {names.get(other)?.name}
                    </button>
                  </>
                )}
              </li>
            )
          })}
        </ul>
        {mine.length === 0 && <p className="aside">None of its relations is in this view.</p>}
      </section>
    </aside>
  )
}
