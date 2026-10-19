import { useState, useEffect, useCallback } from 'react';
import { getLiveDetections } from '../api/detections';
import { useApp } from '../context/AppContext';
import './Detections.css';

const SEV_FILTER = ['All', 'Critical', 'Medium', 'Low'];

const norm = (a) => {
  if (!a || typeof a !== 'object') return null;
  let rawStr;
  try { rawStr = JSON.stringify(a, null, 2); } catch { rawStr = '(not serialisable)'; }
  return {
    id:       a.id        ?? a.alert_id                    ?? String(Math.random()),
    rule:     a.rule      ?? a.rule_id                     ?? '—',
    tech:     a.tech      ?? a.technique                   ?? '—',
    phase:    a.phase     ?? a.mitre_phase                 ?? '—',
    sev:      a.sev       ?? a.severity                    ?? 'Low',
    sevClass: sevToClass(a.sev ?? a.severity               ?? 'low'),
    desc:     a.desc      ?? a.description ?? a.message    ?? '—',
    time:     a.time      ?? a.timestamp                   ?? '—',
    srcip:    a.srcip     ?? a.src_ip                      ?? '—',
    target:   a.target                                     ?? '—',
    agent:    a.agent     ?? a.agent_name                  ?? '—',
    sevLevel: a.sev_level ?? a.level                       ?? 0,
    timeline: Array.isArray(a.timeline) ? a.timeline       : [],
    raw:      a.raw       ?? rawStr,
  };
};

function sevToClass(sev) {
  const s = (sev ?? '').toLowerCase();
  if (s === 'critical') return 'red';
  if (s === 'high')     return 'orange';
  if (s === 'medium')   return 'orange';
  return 'blue';
}

export default function Detections() {
  const { backendOnline, wazuhConnected } = useApp();
  const [alerts,   setAlerts]   = useState([]);
  const [selected, setSelected] = useState(null);
  const [filter,   setFilter]   = useState('All');
  const [loading,  setLoading]  = useState(true);
  const [error,    setError]    = useState(null);

  const fetchAlerts = useCallback(async () => {
    try {
      const res  = await getLiveDetections();
      const data = Array.isArray(res.data)
        ? res.data
        : (res.data?.alerts ?? res.data?.results ?? res.data?.data ?? []);
      setAlerts(data);
      setError(null);
      if (data.length > 0 && !selected) setSelected(data[0]);
    } catch (e) {
      setError(e.response?.data?.detail ?? e.message ?? 'Failed to fetch alerts');
    } finally {
      setLoading(false);
    }
  }, []); // eslint-disable-line

  useEffect(() => {
    if (!backendOnline) { setLoading(false); return; }
    fetchAlerts();
    const iv = setInterval(fetchAlerts, 5000);
    return () => clearInterval(iv);
  }, [backendOnline, fetchAlerts]);

  const visible = Array.isArray(alerts)
    ? (filter === 'All' ? alerts : alerts.filter(a =>
        (a.sev ?? a.severity ?? '').toLowerCase() === filter.toLowerCase()))
    : [];

  const critical = visible.filter(a => (a.sev ?? a.severity ?? '').toLowerCase() === 'critical').length;
  const medium   = visible.filter(a => (a.sev ?? a.severity ?? '').toLowerCase() === 'medium').length;

  return (
    <div className="detections-page">
      <header className="page-topbar detections-topbar">
        <div className="page-topbar-left">
          <h1 className="text-sans-bold-16">Detections</h1>
          <span className="text-sans-13 text-secondary">— Wazuh alert feed</span>
        </div>
        <div className="detections-topbar-right">
          <div className={`wazuh-status ${wazuhConnected ? 'wazuh-status--ok' : 'wazuh-status--off'}`}>
            <span className={`dot dot-6 ${wazuhConnected ? 'dot-green dot-glow-green pulse' : 'dot-red'}`} />
            <span className="text-mono-11">{wazuhConnected ? 'Wazuh live' : 'Wazuh offline'}</span>
          </div>
          {alerts.length > 0 && (
            <button className="btn btn-ghost text-sans-12" onClick={() => { setAlerts([]); setSelected(null); }}>
              Clear
            </button>
          )}
        </div>
      </header>

      <div className="stats-strip">
        {[
          { v: critical,      label: 'Critical',    color: 'var(--accent-red)'    },
          { v: medium,        label: 'Medium',       color: 'var(--accent-orange)' },
          { v: alerts.length, label: 'Total alerts', color: 'var(--accent-cyan)'  },
          { v: visible.length,label: 'Showing',      color: 'var(--text-primary)' },
        ].map(s => (
          <div key={s.label} className="stat-strip-item">
            <div className="stat-strip-value text-sans-bold-24" style={{ color: s.color }}>{s.v}</div>
            <div className="stat-strip-label text-sans-12 text-secondary">{s.label}</div>
          </div>
        ))}
      </div>

      <div className="detections-split">
        <div className="alert-feed">
          <div className="feed-header">
            <span className="feed-title text-sans-med-13">Alert feed</span>
            <div className="feed-filters">
              {SEV_FILTER.map(f => (
                <button key={f}
                  className={`filter-btn text-mono-10 ${filter === f ? 'filter-btn--active' : ''}`}
                  onClick={() => setFilter(f)}>
                  {f}
                </button>
              ))}
            </div>
            <span className="feed-count text-mono-11 text-secondary">{visible.length}</span>
          </div>

          <div className="feed-list">
            {loading && <div className="feed-empty"><div className="spinner" /></div>}

            {!loading && !backendOnline && alerts.length === 0 && (
              <div className="feed-empty text-sans-13 text-secondary">Backend offline</div>
            )}

            {!loading && backendOnline && error && (
              <div className="feed-empty text-sans-13" style={{ color: 'var(--accent-red)', padding: '16px' }}>
                ⚠ {error}
              </div>
            )}

            {!loading && backendOnline && !error && alerts.length === 0 && (
              <div className="feed-empty text-sans-13 text-secondary">
                No alerts yet.{' '}
                {wazuhConnected ? 'Run a campaign to generate alerts.' : 'Wazuh is not connected.'}
              </div>
            )}

            {visible.map(raw => {
              const a = norm(raw);
              if (!a) return null;
              const isActive = selected && norm(selected)?.id === a.id;
              return (
                <div key={a.id}
                  className={`alert-feed-item ${isActive ? 'alert-feed-item--active' : ''}`}
                  onClick={() => setSelected(raw)}>
                  <div className="alert-feed-header">
                    <span className={`dot dot-6 dot-${a.sevClass} dot-glow-${a.sevClass}`} />
                    <span className="text-mono-11 text-cyan">{a.rule}</span>
                    <span className="text-mono-11 text-secondary">· {a.tech} · {a.sev}</span>
                  </div>
                  <div className="alert-feed-desc text-sans-13">{a.desc}</div>
                  <div className="alert-feed-footer">
                    <span className="text-mono-10 text-secondary">{a.time}</span>
                    <span className="alert-tag text-mono-10">{a.tech}</span>
                    <span className="alert-tag text-mono-10">{a.phase}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {selected ? (
          <AlertDetails alert={norm(selected)} />
        ) : (
          <div className="alert-details-panel"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <span className="text-sans-13 text-secondary">Select an alert to inspect</span>
          </div>
        )}
      </div>
    </div>
  );
}

function AlertDetails({ alert: a }) {
  if (!a) return null;
  return (
    <div className="alert-details-panel fade-in">
      <div className="details-section">
        <div className="text-mono-11 text-secondary">
          Rule <span className="text-cyan">{a.rule}</span> · fired {a.time}
        </div>
        <h2 className="details-title text-sans-bold-16">{a.desc}</h2>
        <div className="details-tags">
          <span className={`tag tag-sev tag-sev--${a.sevClass}`}>{a.sev}</span>
          <span className="tag tag-tech">{a.tech}</span>
          <span className="tag tag-phase">{a.phase}</span>
        </div>
      </div>

      <div className="details-section">
        <div className="section-label text-mono-10">ALERT DETAILS</div>
        <div className="details-grid">
          {[
            ['Source IP',        a.srcip],
            ['Target',           a.target],
            ['Agent',            a.agent],
            ['Severity Level',   a.sevLevel],
            ['ATT&CK Technique', a.tech],
            ['ATT&CK Phase',     a.phase],
          ].map(([label, val]) => (
            <div key={label} className="detail-box">
              <div className="text-mono-10 text-secondary">{label}</div>
              <div className="text-mono-12"
                style={label === 'ATT&CK Technique' ? { color: 'var(--accent-cyan)' } : {}}>
                {val ?? '—'}
              </div>
            </div>
          ))}
        </div>
      </div>

      {a.timeline?.length > 0 && (
        <div className="details-section">
          <div className="section-label text-mono-10">CAMPAIGN TIMELINE</div>
          <div className="timeline">
            {a.timeline.map((t, i) => (
              <div key={i} className="timeline-item">
                <div className="timeline-marker">
                  <span className={`dot dot-6 dot-${t.color ?? 'cyan'}`} />
                  {i < a.timeline.length - 1 && <div className="timeline-line" />}
                </div>
                <div className="timeline-content">
                  <div className="text-mono-10 text-secondary">{t.time ?? t.timestamp}</div>
                  <div className="text-sans-12 text-secondary">{t.desc ?? t.description}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="details-section">
        <div className="section-label text-mono-10">RAW WAZUH LOG</div>
        <pre className="raw-log text-mono-11">{a.raw}</pre>
      </div>
    </div>
  );
}