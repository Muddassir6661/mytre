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
  const [reports,  setReports]  = useState([]);
  const [expanded, setExpanded] = useState(null);   // full ReportDetail for the open card
  const [loading,  setLoading]  = useState(true);
  const [error,    setError]    = useState(null);

  useEffect(() => {
    if (!backendOnline) { setLoading(false); return; }
    getReports()
      .then(res => setReports(res.data ?? []))
      .catch(e  => setError(e.message))
      .finally(() => setLoading(false));
  }, [backendOnline]);

  const handleView = async (id) => {
    if (expanded?.id === id) { setExpanded(null); return; }
    try {
      const res = await getReport(id);
      setExpanded(res.data);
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
          <EmptyState icon="offline" title="Backend offline"
            sub="Start the FastAPI server to view reports." />
        )}

        {!loading && backendOnline && error && (
          <EmptyState icon="error" title="Failed to load reports"
            sub={error} />
        )}

        {!loading && backendOnline && !error && reports.length === 0 && (
          <EmptyState icon="reports" title="No reports yet"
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
                  detail={expanded?.id === r.id ? expanded : null}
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

function CampaignCard({ report: r, detail, onView, onExport }) {
  const phases = r.phases ?? [];
  const statusDot =
    r.status === 'complete' || r.status === 'completed' ? 'dot-green' :
    r.status === 'failed'                               ? 'dot-red'   : 'dot-orange';
  const duration = r.duration_s != null ? `${r.duration_s.toFixed(1)}s` : '—';

  return (
    <article className="campaign-card" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
        <span className={`dot dot-10 ${statusDot}`} />
        <div className="campaign-card-info">
          <div className="text-sans-med-13">{r.campaign_name ?? r.name}</div>
          <div className="text-sans-12 text-secondary">
            Target: {r.target_ip ?? r.target} · {r.total_stages ?? r.stages} stages · {r.started_at?.slice(0,10) ?? r.date}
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
          <StatItem value={r.detected ?? 0} color="var(--accent-green)" label="detected" />
          <StatItem value={r.missed ?? 0} color="var(--accent-red)" label="missed" />
          <StatItem value={r.alerts_fired ?? 0} color="var(--accent-orange)" label="alerts" />
          <StatItem value={duration} color="var(--text-primary)" label="duration" />
        </div>
        <div className="campaign-card-actions">
          <button className="btn btn-ghost text-sans-12" onClick={onView}>
            {detail ? 'Hide' : 'View'}
          </button>
          <button className="btn btn-ghost text-sans-12" onClick={onExport}>Export JSON</button>
        </div>
      </div>

      {detail && (
        <div style={{ marginTop: '12px', borderTop: '1px solid var(--border-color)', paddingTop: '12px' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ color: 'var(--text-secondary)' }}>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>#</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>Technique</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>ATT&CK</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>Status</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>Detection</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>Rules fired</th>
                <th style={{ textAlign:'left', padding:'4px 8px' }}>Duration</th>
              </tr>
            </thead>
            <tbody>
              {(detail.stages ?? []).map(s => (
                <tr key={s.index} style={{ borderTop: '1px solid var(--border-color)' }}>
                  <td style={{ padding:'4px 8px', color:'var(--text-secondary)' }}>{s.index + 1}</td>
                  <td style={{ padding:'4px 8px' }}>{s.technique_name}</td>
                  <td style={{ padding:'4px 8px', color:'var(--text-secondary)' }}>{s.attck_id}</td>
                  <td style={{ padding:'4px 8px', color: s.status === 'success' ? 'var(--accent-green)' : s.status === 'failed' ? 'var(--accent-red)' : 'var(--text-secondary)' }}>{s.status}</td>
                  <td style={{ padding:'4px 8px', color: s.detection === 'detected' ? 'var(--accent-green)' : s.detection === 'missed' ? 'var(--accent-red)' : 'var(--text-secondary)' }}>{s.detection}</td>
                  <td style={{ padding:'4px 8px', color:'var(--text-secondary)' }}>{s.fired_rules?.join(', ') || '—'}</td>
                  <td style={{ padding:'4px 8px', color:'var(--text-secondary)' }}>{s.duration_s != null ? `${s.duration_s.toFixed(1)}s` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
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

const EMPTY_ICONS = {
  offline: (
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M18.364 5.636a9 9 0 0 1 .203 12.519M5.636 5.636a9 9 0 0 0-.203 12.519M12 12v.01M2 2l20 20"/>
    </svg>
  ),
  error: (
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10"/>
      <line x1="12" y1="8" x2="12" y2="12"/>
      <line x1="12" y1="16" x2="12.01" y2="16"/>
    </svg>
  ),
  reports: (
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
      <polyline points="14 2 14 8 20 8"/>
      <line x1="8" y1="13" x2="16" y2="13"/>
      <line x1="8" y1="17" x2="13" y2="17"/>
    </svg>
  ),
};

function EmptyState({ icon, title, sub }) {
  return (
    <div className="reports-center">
      <div className="empty-svg-icon">{EMPTY_ICONS[icon]}</div>
      <div className="text-sans-bold-15">{title}</div>
      {sub && <div className="text-sans-13 text-secondary">{sub}</div>}
    </div>
  );
}
