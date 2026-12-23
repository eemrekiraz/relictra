/** Offset of a zone at a moment, in minutes. */
function offsetMinutes(at: Date, timeZone: string): number {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat('en-US', {
      timeZone,
      hourCycle: 'h23',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
      .formatToParts(at)
      .map((p) => [p.type, Number(p.value)]),
  ) as Record<string, number>
  const wall = Date.UTC(
    parts.year!,
    parts.month! - 1,
    parts.day!,
    parts.hour!,
    parts.minute!,
    parts.second!,
  )
  return Math.round((wall - Math.floor(at.getTime() / 1000) * 1000) / 60000)
}

function offsetText(minutes: number): string {
  const abs = Math.abs(minutes)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${minutes < 0 ? '-' : '+'}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
}

/**
 * Turns a wall-clock value from <input type="datetime-local"> into ISO 8601 with the offset the
 * zone had at that moment. Returns null when a clock change skipped that time, so it never existed.
 * When a clock change repeated the time, the first occurrence is used.
 */
export function withOffset(local: string, timeZone: string): string | null {
  const full = local.length === 16 ? `${local}:00` : local
  const asUtc = Date.parse(`${full}Z`)
  if (Number.isNaN(asUtc)) return null
  const day = 86_400_000
  const candidates = [asUtc - day, asUtc + day].map((t) => offsetMinutes(new Date(t), timeZone))
  const valid = candidates.filter(
    (o) => offsetMinutes(new Date(asUtc - o * 60000), timeZone) === o,
  )
  if (valid.length === 0) return null
  return `${full}${offsetText(Math.max(...valid))}`
}

/** "2026-01-05 12:30:00 UTC+03:00". The offset is always shown. */
export function formatTime(iso: string, timeZone = 'UTC'): string {
  const at = new Date(iso)
  const offset = offsetMinutes(at, timeZone)
  const wall = new Date(at.getTime() + offset * 60000).toISOString().slice(0, 19).replace('T', ' ')
  return `${wall} UTC${offset === 0 ? '' : offsetText(offset)}`
}

export const timeZones: string[] = [
  'UTC',
  ...Intl.supportedValuesOf('timeZone').filter((z) => z !== 'UTC'),
]
