import '@fontsource-variable/inter'
import './styles.css'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, Route, Routes } from 'react-router'
import { Shell } from './components/Shell'
import { ApiError } from './lib/api'
import { AiPage } from './pages/Ai'
import { ActivityPage } from './pages/Activity'
import { ComparePage } from './pages/Compare'
import { DashboardPage } from './pages/Dashboard'
import { EventsPage } from './pages/Events'
import { InvestigationPage } from './pages/Investigation'
import { InvestigationsPage } from './pages/Investigations'
import { LibraryPage } from './pages/Library'
import { RelationshipsPage } from './pages/Relationships'
import { ReportsPage } from './pages/Reports'
import { SearchPage } from './pages/Search'
import { SettingsPage } from './pages/Settings'
import { TimelinePage } from './pages/Timeline'
import { UnusualPage } from './pages/Unusual'

const client = new QueryClient({
  defaultOptions: {
    queries: {
      // The server is on this computer: an offline laptop must keep working.
      networkMode: 'always',
      retry: (count, error) => error instanceof ApiError && error.code === 'offline' && count < 2,
    },
    mutations: { networkMode: 'always' },
  },
})

const NotFound = () => (
  <div className="page">
    <h1>There is nothing at this address</h1>
    <Link to="/">Go to the dashboard</Link>
  </div>
)

createRoot(document.getElementById('root')!).render(
  <QueryClientProvider client={client}>
    <BrowserRouter>
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<DashboardPage />} />
          <Route path="investigations" element={<InvestigationsPage />} />
          <Route path="investigations/:id" element={<InvestigationPage />} />
          <Route path="evidence" element={<LibraryPage />} />
          <Route path="evidence/:id/events" element={<EventsPage />} />
          <Route path="timeline" element={<TimelinePage />} />
          <Route path="relationships" element={<RelationshipsPage />} />
          <Route path="unusual" element={<UnusualPage />} />
          <Route path="ai" element={<AiPage />} />
          <Route path="compare" element={<ComparePage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="search" element={<SearchPage />} />
          <Route path="activity" element={<ActivityPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  </QueryClientProvider>,
)
