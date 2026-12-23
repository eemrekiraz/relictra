import { useCases } from '../lib/api'

/** The timeline, the graph and the AI always look at one investigation. */
export function CasePicker({
  value,
  onChange,
  label = 'Investigation',
  without,
}: {
  value: string
  onChange: (id: string) => void
  label?: string
  without?: string
}) {
  const cases = useCases()
  return (
    <label className="case-picker">
      <span className="label">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="" disabled>
          Choose an investigation
        </option>
        {cases.data?.map((c) => (
          <option key={c.id} value={c.id} disabled={c.id === without}>
            {c.number}, {c.title}
          </option>
        ))}
      </select>
    </label>
  )
}
