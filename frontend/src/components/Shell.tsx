import {
  ChartNoAxesGantt,
  FileClock,
  FileText,
  GitCompareArrows,
  FolderSearch,
  LayoutDashboard,
  type LucideIcon,
  Menu,
  Microscope,
  Radar,
  Search,
  Settings,
  Vault,
  Waypoints,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { matchPath, NavLink, Outlet, useLocation } from 'react-router'
import { useSettings } from '../lib/api'
import { AnalystDialog } from './AnalystDialog'
import { ErrorNotice } from './ui'

const links: [string, string, LucideIcon][] = [
  ['/', 'Dashboard', LayoutDashboard],
  ['/investigations', 'Investigations', FolderSearch],
  ['/evidence', 'Evidence library', Vault],
  ['/timeline', 'Timeline explorer', ChartNoAxesGantt],
  ['/relationships', 'Relationship graph', Waypoints],
  ['/unusual', 'Unusual activity', Radar],
  ['/ai', 'AI investigator', Microscope],
  ['/reports', 'Reports', FileText],
  ['/compare', 'Case comparison', GitCompareArrows],
  ['/search', 'Global search', Search],
  ['/activity', 'Activity log', FileClock],
  ['/settings', 'Settings', Settings],
]

export function Shell() {
  const settings = useSettings()
  const [open, setOpen] = useState(false)
  const main = useRef<HTMLElement>(null)
  const { pathname, search } = useLocation()
  // The timeline, the graph, the AI and the reports open on the investigation the analyst is already in
  const caseId =
    matchPath('/investigations/:id', pathname)?.params.id ?? new URLSearchParams(search).get('case')
  const address = (to: string) => {
    if (!caseId) return to
    if (to === '/compare') return `${to}?a=${caseId}`
    return ['/timeline', '/relationships', '/unusual', '/ai', '/reports'].includes(to) ? `${to}?case=${caseId}` : to
  }
  const first = useRef(true)
  useEffect(() => {
    if (first.current) first.current = false
    else main.current?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }, [pathname])
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <nav className={open ? 'nav nav-open' : 'nav'} aria-label="Main">
        <div className="brand">
          <img src="/mark.svg" alt="" width={30} height={30} />
          <div>
            <strong>RELICTRA</strong>
            <span>Every Trace Tells a Story.</span>
          </div>
          <button
            type="button"
            className="icon-button nav-toggle"
            aria-label="Menu"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            <Menu size={20} />
          </button>
        </div>
        <div className="nav-body">
          <ul>
            {links.map(([to, label, Icon]) => (
              <li key={to}>
                <NavLink to={address(to)} end={to === '/'} onClick={() => setOpen(false)}>
                  <Icon size={17} aria-hidden /> {label}
                </NavLink>
              </li>
            ))}
          </ul>
          {settings.data?.analyst_name && (
            <p className="analyst">
              Recording as <strong>{settings.data.analyst_name}</strong>
            </p>
          )}
        </div>
      </nav>
      <main id="main" ref={main} tabIndex={-1}>
        <ErrorNotice error={settings.error} />
        <Outlet />
      </main>
      {settings.data && !settings.data.analyst_name && <AnalystDialog />}
    </div>
  )
}
