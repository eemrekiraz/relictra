import { type AiState, request, useChange } from '../lib/api'
import { formatBytes } from '../lib/format'
import { CopyButton, ErrorNotice, Notice } from './ui'

const COMMAND = 'ollama pull qwen3.5:9b'

/** Says what is missing for the AI to work, or offers the choice of model. Shows nothing else. */
export function AiSetup({ state }: { state: AiState }) {
  const choose = useChange((model: string) => request<AiState>('PUT', '/ai', { model }))
  const away = !state.local && (
    <Notice tone="warn">
      Ollama is set to run at {state.url}. That is not this computer: the events given to the model are sent there.
    </Notice>
  )
  if (!state.reachable || state.models.length === 0)
    return (
      <section className="setup">
        <h2>{state.reachable ? 'Ollama is running, but it has no model yet' : 'The AI investigator needs Ollama'}</h2>
        <p>
          This part is optional. Everything else in RELICTRA works without it. Ollama is free, runs the model on this
          computer and needs no account.
        </p>
        <ol>
          {!state.reachable && (
            <li>
              Install Ollama from{' '}
              <a href="https://ollama.com/download" target="_blank" rel="noreferrer">
                ollama.com/download
              </a>
              , or start it if you already have it.
            </li>
          )}
          <li>
            Download a model. Open a terminal and run{' '}
            <span className="command">
              <code>{COMMAND}</code>
              <CopyButton text={COMMAND} label="Copy the command" />
            </span>
            <br />
            <small>
              6.6 GB, for a graphics card with about 8 GB of memory. On a smaller computer use qwen3.5:4b, which is less
              reliable.
            </small>
          </li>
          <li>Come back here. This page notices it by itself.</li>
        </ol>
        {!state.reachable && <p className="aside">{state.detail}</p>}
        {away}
      </section>
    )
  return (
    <>
      {away}
      {(state.models.length > 1 || !state.selected) && (
        <label className="case-picker model-picker">
          <span className="label">Model</span>
          <select
            value={state.selected ?? ''}
            disabled={choose.isPending}
            onChange={(e) => choose.mutate(e.target.value)}
          >
            <option value="" disabled>
              Choose a model
            </option>
            {state.models.map((m) => (
              <option key={m.name} value={m.name}>
                {m.name}, {formatBytes(m.size)}
              </option>
            ))}
          </select>
        </label>
      )}
      <ErrorNotice error={choose.error} />
    </>
  )
}
