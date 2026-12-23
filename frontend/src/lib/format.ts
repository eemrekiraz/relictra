export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes
  let unit = -1
  do {
    value /= 1024
    unit++
  } while (value >= 1024 && unit < units.length - 1)
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`
}

export function hashBytes(sha256: string): number[] {
  return Array.from({ length: 32 }, (_, i) => parseInt(sha256.slice(i * 2, i * 2 + 2), 16))
}

/** Classic hex view: offset, bytes, printable ASCII. */
export function hexRows(hex: string): { offset: string; bytes: string; text: string }[] {
  const rows = []
  for (let i = 0; i < hex.length; i += 32) {
    const pairs = hex.slice(i, i + 32).match(/../g) ?? []
    rows.push({
      offset: (i / 2).toString(16).padStart(4, '0'),
      bytes: pairs.join(' '),
      text: pairs
        .map((p) => {
          const code = parseInt(p, 16)
          return code >= 32 && code < 127 ? String.fromCharCode(code) : '.'
        })
        .join(''),
    })
  }
  return rows
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** 7200 becomes "2 hours". Uneven lengths are rounded and say so. */
export function spanText(seconds: number): string {
  const units: [number, string][] = [
    [86_400, 'day'],
    [3600, 'hour'],
    [60, 'minute'],
    [1, 'second'],
  ]
  const [size, name] = units.find(([s]) => seconds >= s) ?? units[3]!
  const value = Math.round((seconds / size) * 10) / 10
  return `${value * size === seconds ? '' : 'about '}${plural(value, name)}`
}
