import { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { getCampaign, getCampaignStages, stopCampaign } from '../api/campaigns';
import { getLiveDetections } from '../api/detections';
import { PHASES } from '../config/constants';
import './Dashboard.css';

const IconOffline = ({ className }) => (
  <svg className={className} width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M18.364 5.636a9 9 0 0 1 .203 12.519M5.636 5.636a9 9 0 0 0-.203 12.519M12 12v.01M2 2l20 20"/>
  </svg>
);

const IconError = ({ className }) => (
  <svg className={className} width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10"/>
    <line x1="12" y1="8" x2="12" y2="12"/>
    <line x1="12" y1="16" x2="12.01" y2="16"/>
  </svg>
);

const IconTarget = ({ className }) => (
  <svg className={className} width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10"/>
    <circle cx="12" cy="12" r="6"/>
    <circle cx="12" cy="12" r="2"/>
  </svg>
);

const IconClose = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
    <line x1="18" y1="6" x2="6" y2="18"/>
    <line x1="6" y1="6" x2="18" y2="18"/>
  </svg>
);

export default function Dashboard() {
  const navigate = useNavigate();
  const { activeCampaign, refreshHealth, backendOnline } = useApp();

  const [detail,            setDetail]            = useState(null);
  const [stages,            setStages]            = useState([]);
  const [log,               setLog]               = useState([]);
  const [alerts,            setAlerts]            = useState([]);
  const [loading,           setLoading]           = useState(true);
  const [fetchErr,          setFetchErr]          = useState(null);
  const [stopping,          setStopping]          = useState(false);
  const [completedCampaign, setCompletedCampaign] = useState(null); // latches finished campaign for popup
  const logEndRef      = useRef(null);
  const latestSnapshot = useRef({ detail: null, stages: [], log: [], alerts: [] });

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [log]);

  const fetchAll = useCallback(async (id) => {
    try {
      setFetchErr(null);

      // fetch campaign detail
      let campaignData = null;
      try {
        const r = await getCampaign(id);
        campaignData = r.data;
      } catch (e) {
        console.error('getCampaign failed:', e.message);
      }

      // fetch stages
      let stagesData = [];
      try {
        const r = await getCampaignStages(id);
        const raw = r.data;
        stagesData = Array.isArray(raw)
          ? raw
          : (raw?.stages ?? raw?.results ?? []);
      } catch (e) {
        console.error('getCampaignStages failed:', e.message);
      }

      // fetch alerts
      let alertsData = [];
      try {
        const r = await getLiveDetections();
        alertsData = Array.isArray(r.data)
          ? r.data
          : (r.data?.alerts ?? r.data?.results ?? r.data?.data ?? []);
      } catch (e) {
        console.error('getLiveDetections failed:', e.message);
      }

      setDetail(campaignData);
      setStages(stagesData);
      setLog(Array.isArray(campaignData?.log) ? campaignData.log : []);
      setAlerts(alertsData);
      latestSnapshot.current = {
        detail: campaignData,
        stages: stagesData,
        log: Array.isArray(campaignData?.log) ? campaignData.log : [],
        alerts: alertsData,
      };

    } catch (e) {
      console.error('Dashboard fetchAll error:', e);
      setFetchErr(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  // Latch popup when campaign status transitions to completed/failed
  const prevStatus = useRef(null);
  useEffect(() => {
    const status = detail?.status;
    if (!status) return;                          // ignore null/undefined — don't record as prev
    const wasRunning = prevStatus.current === 'running';
    prevStatus.current = status;
    if (wasRunning && (status === 'completed' || status === 'failed')) {
      setCompletedCampaign({ ...latestSnapshot.current });
    }
  }, [detail?.status]);

  useEffect(() => {
    if (!activeCampaign?.id) {
      setLoading(false);
      // keep last campaign data visible — don't clear
      return;
    }
    setLoading(true);
    fetchAll(activeCampaign.id);
    const iv = setInterval(() => {
      fetchAll(activeCampaign.id);
    }, 5000);
    return () => clearInterval(iv);
  }, [activeCampaign?.id, fetchAll]);

  const handleStop = async () => {
    if (!activeCampaign?.id) return;
    setStopping(true);
    try {
      await stopCampaign(activeCampaign.id);
      await refreshHealth();
    } catch (e) {
      console.error('Stop failed:', e.message);
    } finally {
      setStopping(false);
    }
  };

  // ── No backend ──────────────────────────────────────────────
  if (!backendOnline) {
    return (
      <div className="dashboard-page">
        <header className="page-topbar">
          <div className="page-topbar-left">
            <h1 className="text-sans-bold-16">Dashboard</h1>
          </div>
        </header>
        <div className="dashboard-empty">
          <IconOffline className="empty-svg-icon" />
          <div className="text-sans-bold-15">Backend offline</div>
          <div className="text-sans-13 text-secondary">
            Start the FastAPI server at <code className="text-mono-12 text-cyan">http://localhost:8000</code>
          </div>
        </div>
      </div>
    );
  }

  // ── Loading ─────────────────────────────────────────────────
  if (loading) {
    return (
      <div className="dashboard-page">
        <header className="page-topbar">
          <div className="page-topbar-left">
            <h1 className="text-sans-bold-16">Dashboard</h1>
          </div>
        </header>
        <div className="dashboard-empty">
          <div className="spinner" />
        </div>
      </div>
    );
  }

  // ── Fetch error ─────────────────────────────────────────────
  if (fetchErr) {
    return (
      <div className="dashboard-page">
        <header className="page-topbar">
          <div className="page-topbar-left">
            <h1 className="text-sans-bold-16">Dashboard</h1>
          </div>
        </header>
        <div className="dashboard-empty">
          <IconError className="empty-svg-icon" />
          <div className="text-sans-bold-15">Failed to load campaign</div>
          <div className="text-sans-13 text-secondary">{fetchErr}</div>
          <button className="btn btn-ghost mt-16" onClick={() => activeCampaign?.id && fetchAll(activeCampaign.id)}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  // ── No active campaign and no previous data ─────────────────
  if (!activeCampaign && !detail) {
    return (
      <div className="dashboard-page">
        <header className="page-topbar">
          <div className="page-topbar-left">
            <h1 className="text-sans-bold-16">Dashboard</h1>
            <span className="text-sans-13 text-secondary">No active campaign</span>
          </div>
          <button className="btn btn-primary text-sans-bold-13" onClick={() => navigate('/new-campaign')}>
            New campaign
          </button>
        </header>
        <div className="dashboard-empty">
          <IconTarget className="empty-svg-icon" />
          <div className="text-sans-bold-15">No campaign running</div>
          <div className="text-sans-13 text-secondary">Launch a campaign to see live progress here.</div>
          <button className="btn btn-primary text-sans-bold-13 mt-16" onClick={() => navigate('/new-campaign')}>
            New campaign
          </button>
        </div>
      </div>
    );
  }

  const campaign  = detail ?? activeCampaign;
  const isRunning = (campaign?.status ?? '').toLowerCase() === 'running';

  return (
    <div className="dashboard-page">
      {completedCampaign && (
        <CampaignResultPopup
          detail={completedCampaign.detail}
          stages={completedCampaign.stages}
          log={completedCampaign.log}
          alerts={completedCampaign.alerts}
          onClose={() => setCompletedCampaign(null)}
        />
      )}

      <header className="page-topbar">
        <div className="page-topbar-left">
          <h1 className="text-sans-bold-16">Dashboard</h1>
          <span className={`campaign-status-pill text-mono-10 ${isRunning ? 'pill--running' : 'pill--done'}`}>
            <span className={`dot dot-6 ${isRunning ? 'dot-orange' : 'dot-green'}`} style={{ marginRight: 5 }} />
            {isRunning ? 'running' : 'complete'}
          </span>
        </div>
        {isRunning
          ? <button className="btn btn-danger text-sans-bold-13" onClick={handleStop} disabled={stopping}>
              {stopping ? 'Stopping…' : 'Stop'}
            </button>
          : <button className="btn btn-primary text-sans-bold-13" onClick={() => navigate('/new-campaign')}>
              New campaign
            </button>
        }
      </header>

      <div className="dashboard-body">
        <div className="dashboard-left">

          {/* Summary cards */}
          <section className="summary-cards">
            <SummaryCard
              value={`${campaign?.completed ?? 0}/${campaign?.total_stages ?? 0}`}
              label="Stages complete" color="cyan" />
            <SummaryCard
              value={campaign?.alerts_fired ?? alerts.length ?? 0}
              label="Wazuh alerts fired" color="orange" />
            <SummaryCard
              value={campaign?.duration_s != null ? `${campaign.duration_s.toFixed(1)}s` : '—'}
              label="Elapsed time" color="white" />
            <SummaryCard
              value={campaign?.failed ?? 0}
              label="Stages failed" color="red" />
          </section>

          {/* Campaign progress + Live log side by side */}
          <div className="dashboard-mid">
            <section className="panel campaign-progress-panel">
              <div className="panel-header" style={{ borderBottom: 'none', paddingBottom: 0 }}>
                <span className="panel-title text-sans-bold-13">Campaign progress</span>
                <span className="panel-meta text-mono-11">
                  {campaign?.yaml ?? campaign?.yaml_preset ?? campaign?.name ?? '—'}
                </span>
              </div>
              <div className="campaign-target">
                <div className="text-sans-bold-16">{campaign?.name ?? '—'}</div>
                <div className="text-mono-12 text-secondary">
                  Target: {campaign?.target ?? campaign?.target_ip ?? '—'}
                  {campaign?.target_desc ? ` · ${campaign.target_desc}` : ''}
                </div>
              </div>

              <PhaseProgressBars stages={stages} />

              <div className="task-list">
                {stages.length === 0
                  ? <div className="text-sans-13 text-secondary" style={{ padding: '8px 0' }}>
                      No stage data yet…
                    </div>
                  : stages.map((s, i) => <TaskItem key={s.id ?? s.stage_id ?? i} stage={s} />)
                }
              </div>
            </section>

            <section className="panel live-log-panel">
              <div className="panel-header">
                <span className="panel-title text-sans-bold-13">Live log</span>
                <span className="panel-meta text-mono-11">{isRunning ? 'streaming' : 'completed'}</span>
              </div>
              <div className="log-container text-mono-12">
                {log.length === 0
                  ? <div className="text-secondary" style={{ padding: '4px 0' }}>
                      No log entries yet…
                    </div>
                  : log.map((line, i) => (
                      <div key={i} className={`log-line ${i === log.length - 1 && isRunning ? 'new-log-line' : ''}`}>
                        {typeof line === 'string'
                          ? <span className="log-msg text-secondary">{line}</span>
                          : <>
                              <span className="log-time text-secondary">{line.time ?? line.timestamp ?? ''}</span>
                              <span className={`log-tag text-${line.tag_color ?? line.level ?? 'blue'}`}>
                                {line.tag ?? `[${line.level ?? 'INFO'}]`}
                              </span>
                              <span className="log-msg text-secondary">{line.msg ?? line.message ?? ''}</span>
                            </>
                        }
                      </div>
                    ))
                }
                <div ref={logEndRef} />
              </div>
            </section>
          </div>

        </div>

        {/* Right — Wazuh alerts */}
        <aside className="dashboard-right">
          <section className="panel wazuh-panel">
            <div className="panel-header">
              <span className="panel-title text-sans-bold-13">Wazuh alerts</span>
              <span className="panel-meta text-mono-11">{alerts.length} fired</span>
            </div>
            {alerts.length === 0
              ? <div className="text-sans-13 text-secondary" style={{ padding: '16px' }}>
                  No alerts yet.
                </div>
              : <div className="alert-list">
                  {alerts.map((a, i) => {
                    const sev = (a.sev ?? a.severity ?? '').toLowerCase();
                    return (
                      <div key={a.id ?? i} className="wazuh-alert-item">
                        <span className={`dot dot-6 ${sev === 'critical' ? 'dot-red dot-glow-red' : 'dot-orange dot-glow-orange'}`}
                          style={{ marginTop: 5 }} />
                        <div className="alert-content">
                          <div className="text-mono-11 text-secondary">
                            Rule {a.rule ?? a.rule_id ?? '—'} · {a.tech ?? a.technique ?? '—'}
                          </div>
                          <div className="text-sans-13 text-secondary">
                            {a.desc ?? a.description ?? a.message ?? '—'}
                          </div>
                          <div className="text-mono-10 text-secondary" style={{ marginTop: 4 }}>
                            {a.time ?? a.timestamp ?? '—'}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
            }
          </section>
        </aside>
      </div>
    </div>
  );
}

function CampaignResultPopup({ detail, stages, log, alerts, onClose }) {
  const d = detail ?? {};
  const isDetected = s => (s.detection ?? '').toLowerCase() === 'detected';
  const isPartial  = s => (s.detection ?? '').toLowerCase() === 'partial';
  const isFailed   = s => (s.status ?? '').toLowerCase() === 'failed';

  return (
    <div className="popup-overlay" onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="popup-panel">
        <div className="popup-header">
          <div>
            <div className="text-sans-bold-16">{d.name ?? 'Campaign complete'}</div>
            <div className="text-mono-11 text-secondary">
              {d.target_ip ?? '—'} · {d.total_stages ?? stages.length} stages · {
                d.duration_s != null ? `${d.duration_s.toFixed(1)}s` : '—'
              }
            </div>
          </div>
          <button className="popup-close" onClick={onClose} aria-label="Close">
            <IconClose />
          </button>
        </div>

        {/* Summary cards */}
        <div className="summary-cards" style={{ padding: '0 0 16px' }}>
          <SummaryCard value={`${d.completed ?? 0}/${d.total_stages ?? 0}`} label="Stages complete" color="cyan" />
          <SummaryCard value={d.alerts_fired ?? alerts.length ?? 0}         label="Wazuh alerts"    color="orange" />
          <SummaryCard value={d.detected ?? 0}                               label="Detected"        color="green" />
          <SummaryCard value={d.failed ?? 0}                                 label="Failed"          color="red" />
        </div>

        {/* Stage table */}
        <div className="popup-section-title text-sans-bold-13">Stage results</div>
        <div className="popup-table-wrap">
          <table className="popup-table text-sans-12">
            <thead>
              <tr className="text-secondary">
                <th>#</th><th>Technique</th><th>ATT&CK</th>
                <th>Status</th><th>Detection</th><th>Rules fired</th><th>Duration</th>
              </tr>
            </thead>
            <tbody>
              {stages.map((s, i) => (
                <tr key={s.index ?? i}>
                  <td className="text-secondary">{(s.index ?? i) + 1}</td>
                  <td>{s.technique_name ?? s.name ?? '—'}</td>
                  <td className="text-secondary">{s.attck_id ?? '—'}</td>
                  <td style={{ color: isFailed(s) ? 'var(--accent-red)' : 'var(--accent-green)' }}>{s.status}</td>
                  <td style={{ color: isDetected(s) ? 'var(--accent-green)' : isPartial(s) ? 'var(--accent-orange)' : 'var(--text-secondary)' }}>{s.detection}</td>
                  <td className="text-secondary">{s.fired_rules?.join(', ') || '—'}</td>
                  <td className="text-secondary">{s.duration_s != null ? `${s.duration_s.toFixed(1)}s` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Live log */}
        <div className="popup-section-title text-sans-bold-13" style={{ marginTop: 16 }}>Log</div>
        <div className="log-container text-mono-12" style={{ maxHeight: 200, overflowY: 'auto' }}>
          {log.map((line, i) => (
            <div key={i} className="log-line">
              {typeof line === 'string'
                ? <span className="log-msg text-secondary">{line}</span>
                : <span className="log-msg text-secondary">{line.msg ?? line.message ?? ''}</span>
              }
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function SummaryCard({ value, label, color }) {
  return (
    <div className="summary-card">
      <div className={`card-value text-${color} text-sans-bold-24`}>{value}</div>
      <div className="card-label text-sans-12">{label}</div>
    </div>
  );
}

function PhaseProgressBars({ stages }) {
  const counts = {};
  stages.forEach(s => {
    const raw = (s.phase ?? '').toLowerCase();
    const phase =
      raw.includes('recon')   ? 'recon'    :
      raw.includes('access')  ? 'access'   :
      raw.includes('discov')  ? 'discover' :
      raw.includes('lateral') ? 'lateral'  :
      raw.includes('exfil')   ? 'exfil'    : raw;
    if (!counts[phase]) counts[phase] = { total: 0, done: 0 };
    counts[phase].total++;
    if (['done', 'completed', 'success'].includes((s.status ?? '').toLowerCase())) {
      counts[phase].done++;
    }
  });

  return (
    <div className="progress-tracker">
      <div className="progress-bars-row">
        {PHASES.map(p => {
          const c = counts[p.id];
          const pct = c ? c.done / c.total : 0;
          return (
            <div key={p.id} className="progress-bar-seg-wrap">
              <div className="progress-bar-seg" style={{ backgroundColor: 'var(--border-light)' }}>
                <div className="progress-bar-fill" style={{ backgroundColor: p.color, width: `${pct * 100}%` }} />
              </div>
            </div>
          );
        })}
      </div>
      <div className="progress-labels-row">
        {PHASES.map(p => (
          <div key={p.id} className="progress-label text-mono-10 text-secondary">
            <span className="dot dot-6" style={{ backgroundColor: counts[p.id] ? p.color : 'var(--border-light)' }} />
            {p.name.split(' ')[0]}
          </div>
        ))}
      </div>
    </div>
  );
}

function TaskItem({ stage }) {
  const raw    = (stage.phase ?? '').toLowerCase();
  const phaseId =
    raw.includes('recon')   ? 'recon'    :
    raw.includes('access')  ? 'access'   :
    raw.includes('discov')  ? 'discover' :
    raw.includes('lateral') ? 'lateral'  :
    raw.includes('exfil')   ? 'exfil'    : raw;

  const color     = PHASES.find(p => p.id === phaseId)?.color ?? 'var(--text-secondary)';
  const status    = (stage.status ?? '').toLowerCase();
  const isRunning = status === 'running';
  const isFailed  = status === 'failed';

  return (
    <div
      className={`task-item ${isRunning ? 'task-item--running' : ''} ${status === 'queued' ? 'opacity-50' : ''}`}
      style={{ borderColor: status === 'queued' ? 'var(--border-light)' : color }}
    >
      <div className="task-phase text-mono-9" style={{ color }}>
        {phaseId}
      </div>
      <div className={`task-name text-sans-13 ${isRunning ? '' : 'text-secondary'}`}>
        {stage.technique_name ?? stage.name ?? stage.stage_name ?? '—'}
      </div>
      <div className={`task-status text-mono-10 ${
        ['done','success','completed'].includes(status) ? 'status-task-done tag' :
        status === 'running' ? 'status-task-running tag' : 'status-task-queued'
      }`} style={isFailed ? { background: 'rgba(240,96,79,0.15)', color: 'var(--accent-red)' } : {}}>
        {stage.status ?? '—'}
      </div>
    </div>
  );
}