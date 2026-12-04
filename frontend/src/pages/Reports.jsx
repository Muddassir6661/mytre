import { useState, useEffect } from 'react';
import { getReports, getReport } from '../api/reports';
import { useApp } from '../context/AppContext';
import './Reports.css';

const PHASE_LABELS = {
  recon: 'Recon', access: 'Initial Access', discover: 'Discovery',
  lateral: 'Lateral', exfil: 'Exfil',
  // accept raw strings from backend too
  reconnaissance: 'Recon', 'initial access': 'Initial Access',
  discovery: 'Discovery', 'lateral movement': 'Lateral', exfiltration: 'Exfil',
};

export default function Reports() {
  const { backendOnline } = useApp();
  const [reports, setReports]   = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error,   setError]     = useState(null);

  useEffect(() => {
    if (!backendOnline) { setLoading(false); return; }
    getReports()
      .then(res => setReports(res.data ?? []))
      .catch(e  => setError(e.message))
      .finally(() => setLoading(false));
  }, [backendOnline]);

  const handleView = async (id) => {
    try {
      const res = await getReport(id);
      console.log('Report detail:', res.data);
      // TODO: open a detail modal or navigate to /reports/:id
    } catch (e) { console.error(e); }
  };

  const handleExport = async (id) => {
    // shortcut: JSON download only; add PDF route when reporting module supports it
    const res = await getReport(id);
    const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' });
    const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: `report-${id}.json` });
    a.click();
    URL.revokeObjectURL(a.href);
  };

  return (
    <div className="reports-page">
      <header className="page-topbar">
        <div className="page-topbar-left">
          <h1 className="text-sans-bold-16">Reports</h1>
          <span className="text-sans-13 text-secondary">— Past campaigns</span>
        </div>
      </header>

      <div className="reports-body">
        {loading && <div className="reports-center"><div className="spinner" /></div>}

        {!loading && !backendOnline && (
          <EmptyState icon="⚡" title="Backend offline"
            sub="Start the FastAPI server to view reports." />
        )}

        {!loading && backendOnline && error && (
          <EmptyState icon="✕" title="Failed to load reports"
            sub={error} />
        )}

        {!loading && backendOnline && !error && reports.length === 0 && (
          <EmptyState icon="📋" title="No reports yet"
            sub="Completed campaigns will appear here." />
        )}

        {!loading && reports.length > 0 && (
          <>
            <div className="reports-list-header text-mono-11 text-secondary">
              {reports.length} campaign{reports.length !== 1 ? 's' : ''} · sorted by date
            </div>
            <div className="campaign-cards">
              {reports.map(r => (
                <CampaignCard
                  key={r.id}
                  report={r}
                  onView={() => handleView(r.id)}
                  onExport={() => handleExport(r.id)}
                />
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function CampaignCard({ report: r, onView, onExport }) {
  const phases = r.phases ?? [];
  const statusDot =
    r.status === 'complete' || r.status === 'completed' ? 'dot-green' :
    r.status === 'failed'                               ? 'dot-red'   : 'dot-orange';

  return (
    <article className="campaign-card">
      <span className={`dot dot-10 ${statusDot}`} />
      <div className="campaign-card-info">
        <div className="text-sans-med-13">{r.name}</div>
        <div className="text-sans-12 text-secondary">
          Target: {r.target} · {r.stages_total ?? r.stages} stages · {r.date ?? r.created_at}
        </div>
        {phases.length > 0 && (
          <div className="campaign-tags">
            {phases.map(p => {
              const key = (p ?? '').toLowerCase();
              return (
                <span key={p} className={`tag tag-${key.replace(' ','-')}`}>
                  {PHASE_LABELS[key] ?? p}
                </span>
              );
            })}
          </div>
        )}
      </div>
      <div className="campaign-card-stats">
        <StatItem
          value={r.completed ?? `${r.stages_complete}/${r.stages_total}`}
          color={r.stages_failed > 0 ? 'var(--accent-red)' : 'var(--accent-green)'}
          label="completed"
        />
        <StatItem
          value={r.alerts_fired ?? r.alerts ?? 0}
          color={r.alerts_fired > 0 ? 'var(--accent-orange)' : 'var(--text-primary)'}
          label="alerts fired"
        />
        <StatItem value={r.duration ?? r.elapsed ?? '—'} color="var(--text-primary)" label="duration" />
      </div>
      <div className="campaign-card-actions">
        <button className="btn btn-ghost text-sans-12" onClick={onView}>View</button>
        <button className="btn btn-ghost text-sans-12" onClick={onExport}>Export JSON</button>
      </div>
    </article>
  );
}

function StatItem({ value, color, label }) {
  return (
    <div className="stat-item">
      <span className="stat-value text-sans-med-13" style={{ color }}>{value}</span>
      <span className="stat-label text-sans-12 text-secondary">{label}</span>
    </div>
  );
}

function EmptyState({ icon, title, sub }) {
  return (
    <div className="reports-center">
      <div className="empty-icon">{icon}</div>
      <div className="text-sans-bold-15">{title}</div>
      {sub && <div className="text-sans-13 text-secondary">{sub}</div>}
    </div>
  );
}
