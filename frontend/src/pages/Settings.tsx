import { AnalystForm } from '../components/AnalystDialog'
import { ErrorNotice } from '../components/ui'
import { useSettings, useSystem } from '../lib/api'

export function SettingsPage() {
  const settings = useSettings()
  const system = useSystem()
  const s = system.data
  return (
    <div className="page settings">
      <h1>Settings</h1>
      <section>
        <h2>Analyst</h2>
        {settings.data?.analyst_name && (
          <AnalystForm
            key={settings.data.analyst_name}
            current={settings.data.analyst_name}
            action="Save name"
          />
        )}
      </section>
      <ErrorNotice error={system.error} />
      {s && (
        <>
          <section>
            <h2>This installation</h2>
            <dl>
              <div>
                <dt>Version</dt>
                <dd>{s.version}</dd>
              </div>
              <div>
                <dt>Data folder</dt>
                <dd>
                  <code>{s.data_dir}</code>
                </dd>
              </div>
              <div>
                <dt>Database</dt>
                <dd>{s.database === 'sqlite' ? 'SQLite, in the data folder' : 'PostgreSQL'}</dd>
              </div>
              <div>
                <dt>Runs on</dt>
                <dd>
                  {s.platform}, Python {s.python}
                </dd>
              </div>
            </dl>
          </section>
          <section>
            <h2>Optional programs</h2>
            <p>What was found on this computer just now. Reading evidence needs neither.</p>
            <table>
              <thead>
                <tr>
                  <th>Program</th>
                  <th>Found</th>
                </tr>
              </thead>
              <tbody>
                {s.tools.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <strong>{t.name}</strong>
                      <br />
                      <small>{t.purpose}</small>
                    </td>
                    <td>
                      <span className={t.available ? 'tag integrity-verified' : 'tag'}>
                        {t.available ? 'Yes' : 'No'}
                      </span>
                      <br />
                      <small>{t.detail}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
          <section>
            <h2>Formats</h2>
            <p>
              RELICTRA reads events out of all of these and recognises them by content. Any other
              file can be stored and verified, but not read.
            </p>
            <table>
              <thead>
                <tr>
                  <th>Format</th>
                  <th>Read with</th>
                </tr>
              </thead>
              <tbody>
                {s.formats.map((f) => (
                  <tr key={f.id}>
                    <td>{f.label}</td>
                    <td>{f.engine === 'relictra' ? 'RELICTRA itself' : f.engine}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </div>
  )
}
