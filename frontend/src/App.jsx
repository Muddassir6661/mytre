import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { AppProvider } from './context/AppContext';
import Sidebar from './components/Sidebar';
import Dashboard from './pages/Dashboard';
import NewCampaign from './pages/NewCampaign';
import Reports from './pages/Reports';
import Detections from './pages/Detections';
import AttackCoverage from './pages/AttackCoverage';
import './App.css';

export default function App() {
  return (
    <BrowserRouter>
      <AppProvider>
        <div className="app-shell">
          <Sidebar />
          <div className="app-main">
            <Routes>
              <Route path="/"                element={<Dashboard />} />
              <Route path="/new-campaign"    element={<NewCampaign />} />
              <Route path="/reports"         element={<Reports />} />
              <Route path="/detections"      element={<Detections />} />
              <Route path="/attack-coverage" element={<AttackCoverage />} />
            </Routes>
          </div>
        </div>
      </AppProvider>
    </BrowserRouter>
  );
}
