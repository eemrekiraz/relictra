import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY } from 'd3-force'
import type { Entity, Relation } from './api'

export interface Placed {
  entity: Entity
  x: number
  y: number
}
/** One line per pair, whatever the number of relations between the two. */
export interface Line {
  key: string
  source: number
  target: number
  relations: Relation[]
}

export function lines(relations: Relation[]): Line[] {
  const byPair = new Map<string, Line>()
  for (const r of relations) {
    const key = `${Math.min(r.source, r.target)}-${Math.max(r.source, r.target)}`
    const line = byPair.get(key)
    if (line) line.relations.push(r)
    else byPair.set(key, { key, source: r.source, target: r.target, relations: [r] })
  }
  return [...byPair.values()]
}

/** Places connected entities near each other. The same graph always gets the same picture. */
export function place(entities: Entity[], pairs: Line[]): Map<number, Placed> {
  const nodes = entities.map((entity) => ({ id: entity.seq, entity }) as { id: number; entity: Entity; x: number; y: number })
  const links = pairs.map((p) => ({ source: p.source, target: p.target }))
  forceSimulation(nodes)
    .force('link', forceLink<(typeof nodes)[number], { source: number; target: number }>(links as never).id((n) => n.id).distance(125).strength(0.35))
    .force('apart', forceManyBody().strength(-520).distanceMax(800))
    .force('room', forceCollide(68) /* half a label */)
    .force('x', forceX(0).strength(0.05))
    .force('y', forceY(0).strength(0.09)) // screens are wider than tall
    .stop()
    .tick(320)
  return new Map(nodes.map((n) => [n.id, { entity: n.entity, x: n.x, y: n.y }]))
}

export interface Box {
  x: number
  y: number
  w: number
  h: number
}

export function boundsOf(placed: Iterable<Placed>, aspect: number): Box {
  const all = [...placed]
  if (all.length === 0) return { x: -100, y: -100, w: 200, h: 200 }
  const xs = all.map((p) => p.x)
  const ys = all.map((p) => p.y)
  const pad = 80
  let w = Math.max(...xs) - Math.min(...xs) + pad * 2
  let h = Math.max(...ys) - Math.min(...ys) + pad * 2
  const cx = (Math.max(...xs) + Math.min(...xs)) / 2
  const cy = (Math.max(...ys) + Math.min(...ys)) / 2
  // Two entities should not fill the screen
  w = Math.max(w, 640, h * aspect)
  h = w / aspect
  return { x: cx - w / 2, y: cy - h / 2, w, h }
}

export function zoom(box: Box, factor: number, at = { x: box.x + box.w / 2, y: box.y + box.h / 2 }): Box {
  const w = Math.min(12_000, Math.max(200, box.w * factor))
  const real = w / box.w
  return { x: at.x - (at.x - box.x) * real, y: at.y - (at.y - box.y) * real, w, h: box.h * real }
}
