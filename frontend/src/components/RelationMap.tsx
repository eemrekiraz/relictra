import {
  AppWindow,
  CalendarClock,
  Cog,
  File,
  Globe,
  Link2,
  type LucideIcon,
  Maximize,
  Minus,
  Monitor,
  Plus,
  Usb,
  User,
  Users,
  Wifi,
} from 'lucide-react'
import { type KeyboardEvent, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { EntityKind, Graph } from '../lib/api'
import { plural } from '../lib/format'
import { type Box, boundsOf, lines, place, zoom } from '../lib/layout'
import { kindNames, shortName } from '../lib/names'

export const kindIcons: Record<EntityKind, LucideIcon> = {
  account: User,
  computer: Monitor,
  address: Globe,
  group: Users,
  program: AppWindow,
  file: File,
  service: Cog,
  task: CalendarClock,
  device: Usb,
  website: Link2,
  network: Wifi,
}

export function RelationMap({
  graph,
  selected,
  onSelect,
}: {
  graph: Graph
  selected: number | null
  onSelect: (seq: number) => void
}) {
  const pairs = useMemo(() => lines(graph.relations), [graph])
  const placed = useMemo(() => place(graph.nodes, pairs), [graph, pairs])
  const [aspect, setAspect] = useState(1.6)
  const whole = useMemo(() => boundsOf(placed.values(), aspect), [placed, aspect])
  const [box, setBox] = useState<Box>(whole)
  useEffect(() => setBox(whole), [whole])
  const svg = useRef<SVGSVGElement>(null)
  // The view has the shape of its frame, so that a point on screen is a point in the graph
  useLayoutEffect(() => {
    const element = svg.current!
    const measure = () => {
      const next = element.clientWidth / element.clientHeight
      if (next > 0 && Number.isFinite(next)) setAspect(Math.round(next * 20) / 20)
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    return () => observer.disconnect()
  }, [])
  const drag = useRef<{ x: number; y: number; box: Box } | null>(null)

  // React listens to the wheel passively, which would scroll the page as well
  useEffect(() => {
    const element = svg.current!
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      const r = element.getBoundingClientRect()
      setBox((b) =>
        zoom(b, e.deltaY > 0 ? 1.15 : 0.87, {
          x: b.x + ((e.clientX - r.left) / r.width) * b.w,
          y: b.y + ((e.clientY - r.top) / r.height) * b.h,
        }),
      )
    }
    element.addEventListener('wheel', onWheel, { passive: false })
    return () => element.removeEventListener('wheel', onWheel)
  }, [])

  const onKey = (e: KeyboardEvent) => {
    const move: Record<string, [number, number]> = {
      ArrowLeft: [-1, 0],
      ArrowRight: [1, 0],
      ArrowUp: [0, -1],
      ArrowDown: [0, 1],
    }
    if (e.key in move) {
      const [dx, dy] = move[e.key]!
      setBox((b) => ({ ...b, x: b.x + dx * b.w * 0.1, y: b.y + dy * b.h * 0.1 }))
    } else if (e.key === '+' || e.key === '=') setBox((b) => zoom(b, 0.8))
    else if (e.key === '-') setBox((b) => zoom(b, 1.25))
    else return
    e.preventDefault()
  }

  const near = new Set(
    pairs.filter((p) => p.source === selected || p.target === selected).flatMap((p) => [p.source, p.target]),
  )
  const dim = selected !== null && placed.has(selected)

  return (
    <div className="map">
      <svg
        ref={svg}
        viewBox={`${box.x} ${box.y} ${box.w} ${box.h}`}
        role="group"
        aria-label="Map of entities. The list below it holds the same relations as text."
        onKeyDown={onKey}
        onPointerDown={(e) => {
          drag.current = { x: e.clientX, y: e.clientY, box }
        }}
        onPointerMove={(e) => {
          const from = drag.current
          if (!from || e.buttons === 0) return
          const dx = e.clientX - from.x
          const dy = e.clientY - from.y
          if (Math.hypot(dx, dy) < 5) return // a click that trembled
          e.currentTarget.setPointerCapture(e.pointerId)
          const scale = from.box.w / e.currentTarget.getBoundingClientRect().width
          setBox({ ...from.box, x: from.box.x - dx * scale, y: from.box.y - dy * scale })
        }}
        onPointerUp={() => {
          drag.current = null
        }}
      >
        {pairs.map((p) => {
          const a = placed.get(p.source)!
          const b = placed.get(p.target)!
          const on = selected === p.source || selected === p.target
          return (
            <line key={p.key} className={on ? 'on' : dim ? 'dim' : undefined} x1={a.x} y1={a.y} x2={b.x} y2={b.y}>
              <title>{p.relations.map((r) => `${r.verb} (${r.event_count})`).join(', ')}</title>
            </line>
          )
        })}
        {[...placed.values()].map(({ entity: e, x, y }) => {
          const Icon = kindIcons[e.kind]
          const label = shortName(e.name)
          const state = e.seq === selected ? 'on' : dim && !near.has(e.seq) ? 'dim' : ''
          return (
            <g
              key={e.seq}
              className={`node ${state} ${e.built_in ? 'built-in' : ''}`}
              transform={`translate(${x} ${y})`}
              role="button"
              tabIndex={0}
              aria-pressed={e.seq === selected}
              aria-label={`${kindNames[e.kind]} ${e.name}, ${plural(e.event_count, 'event')}`}
              onClick={() => onSelect(e.seq)}
              onKeyDown={(k) => {
                if (k.key !== 'Enter' && k.key !== ' ') return
                k.preventDefault()
                onSelect(e.seq)
              }}
            >
              <title>{e.name}</title>
              <circle r={20} />
              <Icon x={-9} y={-9} size={18} aria-hidden />
              <text y={36}>{label.name}</text>
              <text y={50} className="context">
                {label.context}
              </text>
            </g>
          )
        })}
      </svg>
      <div className="map-controls">
        <button type="button" className="icon-button" aria-label="Zoom in" onClick={() => setBox((b) => zoom(b, 0.8))}>
          <Plus size={16} />
        </button>
        <button type="button" className="icon-button" aria-label="Zoom out" onClick={() => setBox((b) => zoom(b, 1.25))}>
          <Minus size={16} />
        </button>
        <button type="button" className="icon-button" aria-label="Show everything" onClick={() => setBox(whole)}>
          <Maximize size={15} />
        </button>
      </div>
    </div>
  )
}
