import { type KeyboardEvent, useState } from 'react'
import type { Histogram as Data } from '../lib/api'
import { plural, spanText } from '../lib/format'
import { formatTime } from '../lib/time'

const HEIGHT = 96

/** Events over time. Choosing a bar narrows the timeline to it. */
export function Histogram({
  data,
  zone,
  onRange,
}: {
  data: Data
  zone: string
  onRange: (start: Date, end: Date) => void
}) {
  const [at, setAt] = useState<number | null>(null)
  if (data.buckets.length === 0) return null
  const origin = Date.parse(data.buckets[0]!.start)
  const width = data.seconds * 1000
  const bars = data.buckets.map((b) => ({ ...b, slot: Math.round((Date.parse(b.start) - origin) / width) }))
  const slots = bars.at(-1)!.slot + 1
  const most = Math.max(...bars.map((b) => b.count))
  const current = at === null ? null : (bars[Math.min(at, bars.length - 1)] ?? null)
  const choose = (start: string) =>
    data.seconds > 1 && onRange(new Date(start), new Date(Date.parse(start) + width))

  // One stop for the Tab key; the arrow keys walk over the bars
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
    if (step) setAt(at === null ? 0 : Math.max(0, Math.min(bars.length - 1, at + step)))
    else if ((e.key === 'Enter' || e.key === ' ') && current) choose(current.start)
    else return
    e.preventDefault()
  }

  return (
    <figure className="histogram">
      <figcaption>
        <span>
          Events over time, each bar covers {spanText(data.seconds)}
          {data.seconds > 1 && '. Choose a bar to look closer'}
        </span>
        <output>
          {current && `${formatTime(current.start, zone)}: ${plural(current.count, 'event')}`}
        </output>
      </figcaption>
      <svg
        viewBox={`0 0 ${slots} ${HEIGHT}`}
        preserveAspectRatio="none"
        role="group"
        tabIndex={0}
        aria-label={`${bars.length} bars from ${formatTime(bars[0]!.start, zone)}. Use the arrow keys, then Enter to look closer.`}
        onKeyDown={onKey}
        onFocus={(e) => e.currentTarget.matches(':focus-visible') && setAt(at ?? 0)}
        onBlur={() => setAt(null)}
        onPointerLeave={() => setAt(null)}
      >
        {bars.map((b, i) => {
          // A single event next to thousands must still be visible
          const height = Math.max(3, (b.count / most) * HEIGHT)
          return (
            <g key={b.slot} className={i === at ? 'at' : undefined} onPointerEnter={() => setAt(i)} onClick={() => choose(b.start)}>
              <rect className="hit" x={b.slot} width={1} y={0} height={HEIGHT} />
              <rect x={b.slot + 0.08} width={0.84} y={HEIGHT - height} height={height} />
            </g>
          )
        })}
      </svg>
      <div className="axis">
        <span>{formatTime(bars[0]!.start, zone)}</span>
        {slots > 1 && <span>{formatTime(new Date(origin + slots * width).toISOString(), zone)}</span>}
      </div>
    </figure>
  )
}
