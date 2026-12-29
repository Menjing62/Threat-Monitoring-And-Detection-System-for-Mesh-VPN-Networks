// Page shell (Stage 9): sidebar navigation, live-refresh bar, theme switch.
import { NavLink, Route, Routes } from 'react-router-dom'
import RefreshBar from './components/RefreshBar'
import { Icons } from './components/Icons'
import { RefreshProvider } from './refresh'
import { useTheme } from './theme'
import Dashboard from './pages/Dashboard'
import Nodes from './pages/Nodes'
import NodeDetails from './pages/NodeDetails'
import NetworkActivity from './pages/NetworkActivity'
import Alerts from './pages/Alerts'
import AlertDetails from './pages/AlertDetails'
import History from './pages/History'
import Simulations from './pages/Simulations'
import SimulationDetails from './pages/SimulationDetails'

const LINKS = [
  ['/', 'Dashboard', Icons.dashboard],
  ['/nodes', 'Nodes', Icons.nodes],
  ['/network', 'Network Activity', Icons.network],
  ['/alerts', 'Alerts', Icons.alerts],
  ['/simulations', 'Threat Simulation', Icons.simulation],
  ['/history', 'Historical Data', Icons.history],
]

export default function App() {
  const [theme, toggleTheme] = useTheme()
  return (
    <RefreshProvider>
      <div className="shell">
        <aside className="sidebar">
          <div className="brand">
            <span className="brand-mark"><Icons.mesh width={22} height={22} /></span>
            <span className="brand-text">
              <strong>Mesh Threat Monitor</strong>
              <span>Lab mesh 100.64.0.0/10</span>
            </span>
          </div>
          <nav aria-label="Main">
            {LINKS.map(([to, label, Icon]) => (
              <NavLink key={to} to={to} end={to === '/'}>
                <Icon /><span>{label}</span>
              </NavLink>
            ))}
          </nav>
          <div className="sidebar-foot">
            <p className="lab-label">Laboratory prototype for an isolated testbed only</p>
            <button className="theme-toggle" onClick={toggleTheme}
                    aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
              {theme === 'dark' ? <Icons.sun /> : <Icons.moon />}
              <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
            </button>
          </div>
        </aside>
        <div className="workspace">
          <header className="topline"><RefreshBar /></header>
          <main>
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/nodes" element={<Nodes />} />
              <Route path="/nodes/:id" element={<NodeDetails />} />
              <Route path="/network" element={<NetworkActivity />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route path="/alerts/:id" element={<AlertDetails />} />
              <Route path="/simulations" element={<Simulations />} />
              <Route path="/history" element={<History />} />
              <Route path="/simulations/:id" element={<SimulationDetails />} />
              <Route path="*" element={<p>Page not found.</p>} />
            </Routes>
          </main>
        </div>
      </div>
    </RefreshProvider>
  )
}
