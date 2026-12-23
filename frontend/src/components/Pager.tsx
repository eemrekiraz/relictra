export function Pager({
  total,
  offset,
  size,
  onChange,
}: {
  total: number
  offset: number
  size: number
  onChange: (offset: number) => void
}) {
  if (total <= size) return null
  return (
    <div className="pager">
      <button type="button" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - size))}>
        Previous
      </button>
      <span>
        {offset + 1} to {Math.min(offset + size, total)} of {total}
      </span>
      <button type="button" disabled={offset + size >= total} onClick={() => onChange(offset + size)}>
        Next
      </button>
    </div>
  )
}
