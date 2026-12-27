import { Router, Route, Routes } from './router'
import AppLayout from './components/layout/AppLayout'
import OverviewPage from './pages/Overview'
import PlaygroundPage from './pages/Playground'
import PoliciesPage from './pages/Policies'
import SecurityLabPage from './pages/SecurityLab'
import './App.css'

export default function App() {
  return (
    <Router>
      <AppLayout>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/overview" element={<OverviewPage />} />
          <Route path="/playground" element={<PlaygroundPage />} />
          <Route path="/policies" element={<PoliciesPage />} />
          <Route path="/security-lab" element={<SecurityLabPage />} />
        </Routes>
      </AppLayout>
    </Router>
  )
}
