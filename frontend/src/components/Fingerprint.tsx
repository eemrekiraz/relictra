import { hashBytes } from '../lib/format'

/**
 * A digest drawn as 32 bars, one per byte. Two files look the same only if their hashes agree.
 * With `against`, the recorded digest points up and the current one down; differing bytes turn red.
 */
export function Fingerprint({
  sha256,
  against,
  large = false,
}: {
  sha256: string
  against?: string
  large?: boolean
}) {
  const top = hashBytes(sha256)
  const bottom = hashBytes(against ?? sha256)
  const height = (byte: number) => 1.5 + (byte / 255) * 14
  return (
    <svg
      className={large ? 'fingerprint fingerprint-large' : 'fingerprint'}
      viewBox="0 0 128 32"
      preserveAspectRatio="none"
      role="img"
      aria-label={
        against && against !== sha256
          ? 'The current fingerprint differs from the recorded one'
          : `Fingerprint of SHA-256 ${sha256.slice(0, 8)}`
      }
    >
      {top.map((byte, i) => {
        const other = bottom[i]!
        return (
          <g key={i} className={byte === other ? undefined : 'differs'}>
            <rect x={i * 4} width={2.6} y={16 - height(byte)} height={height(byte)} />
            <rect
              x={i * 4}
              width={2.6}
              y={16}
              height={height(other)}
              opacity={against ? 0.85 : 0.4}
            />
          </g>
        )
      })}
    </svg>
  )
}
