import { useState, useEffect } from 'react';
import { useApp } from '../context/AppContext';
import { getReports, getReport } from '../api/reports';
import { TECHNIQUES, PHASES } from '../config/constants';
import './AttackCoverage.css';

// Derive a per-technique detection status from report.stages (actual backend shape)
function deriveStatus(reports) {
  if (!reports.length) return {};
  const latest = reports[0];
  if (!latest.stages?.length) return {};
  const map = {};
  for (const s of latest.stages) {
    if (!s.technique_id) continue;
    // detection field: 'detected' → 'wazuh', 'missed' → 'missed', else 'none'
    const det = (s.detection ?? '').toLowerCase();
    map[s.technique_id] = {
      status: det === 'detected' ? 'wazuh' : det === 'missed' ? 'missed' : 'none',
      rule: s.fired_rules?.[0] ?? null,
    };
  }
  return map;
}

const STATUS_STYLES = {
  wazuh:   { border:'rgba(58,212,136,0.25)',  bg:'rgba(58,212,136,0.07)',  text:'var(--accent-green)',  tag:'rgba(58,212,136,0.15)' },
  logged:  { border:'rgba(47,224,196,0.28)',  bg:'rgba(47,224,196,0.1)',   text:'var(--accent-cyan)',   tag:'rgba(47,224,196,0.1)'  },
  partial: { border:'rgba(240,168,79,0.25)', bg:'rgba(240,168,79,0.07)',  text:'var(--accent-orange)', tag:'rgba(240,168,79,0.15)' },
  missed:  { border:'rgba(240,96,79,0.2)',    bg:'rgba(240,96,79,0.05)',   text:'var(--accent-red)',    tag:'rgba(240,96,79,0.1)'   },
  none:    { border:'var(--border-color)',     bg:'transparent',            text:'var(--text-secondary)',tag:'rgba(255,255,255,0.05)' },
};

export default function AttackCoverage() {
  const { backendOnline } = useApp();
  const [statusMap, setStatusMap]   = useState({});
  const [loading,   setLoading]     = useState(true);
  const [reportName, setReportName] = useState(null);

  useEffect(() => {
    if (!backendOnline) { setLoading(false); return; }
    getReports()
      .then(res => {
        const summaries = res.data ?? [];
        if (!summaries.length) return;
        setReportName(summaries[0].campaign_name);
        // fetch full report to get stages (list endpoint only returns summaries)
        return getReport(summaries[0].id).then(r => setStatusMap(deriveStatus([r.data])));
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [backendOnline]);

  const wazuhCount   = Object.values(statusMap).filter(d => d?.status === 'wazuh').length;
  const loggedCount  = Object.values(statusMap).filter(d => d?.status === 'logged').length;
  const missedCount  = Object.values(statusMap).filter(d => d?.status === 'missed').length;
  const coveredCount = wazuhCount + loggedCount;
  const hasData      = Object.keys(statusMap).length > 0;

  return (
    <div className="attack-page">
      <header className="page-topbar">
        <div className="page-topbar-left">
          <h1 className="text-sans-bold-16">ATT&amp;CK Coverage</h1>
          <span className="text-sans-13 text-secondary">
            {reportName
              ? `— ${reportName}`
              : hasData ? '— latest campaign' : '— no campaign data yet'}
          </span>
        </div>
      </header>

      <div className="attack-body">
        {/* Stats */}
        <div className="attack-stats">
          {[
            { v: TECHNIQUES.length, label: 'Techniques mapped',  color: 'var(--accent-cyan)'   },
            { v: wazuhCount,        label: 'Wazuh rules fired',  color: 'var(--accent-green)'  },
            { v: loggedCount,       label: 'Executed & logged',  color: 'var(--accent-cyan)'   },
            { v: missedCount,       label: 'Missed / not fired', color: 'var(--accent-red)'    },
          ].map(s => (
            <div key={s.label} className="attack-stat-card panel">
              {loading
                ? <div className="spinner" />
                : <div className="text-sans-bold-24" style={{ color: s.color }}>{s.v}</div>
              }
              <div className="text-sans-12 text-secondary" style={{ marginTop: 4 }}>{s.label}</div>
            </div>
          ))}
        </div>

        {/* Legend */}
        <div className="attack-legend">
          {[
            { color: 'var(--accent-green)',  label: 'Wazuh rule fired'    },
            { color: 'var(--accent-cyan)',   label: 'Executed & logged'   },
            { color: 'var(--accent-orange)', label: 'Partial detection'   },
            { color: 'var(--accent-red)',    label: 'Missed'              },
            { color: 'var(--border-light)',  label: 'Not yet run'         },
          ].map(l => (
            <div key={l.label} className="legend-item">
              <span className="legend-dot" style={{ backgroundColor: l.color }} />
              <span className="text-sans-12 text-secondary">{l.label}</span>
            </div>
          ))}
        </div>

        {!backendOnline && (
          <div className="attack-offline text-sans-13 text-secondary">
            ⚡ Backend offline — run a campaign to populate coverage data.
          </div>
        )}

        {/* Phase cards */}
        <div className="phase-cards">
          {PHASES.map(phase => {
            const techs   = TECHNIQUES.filter(t => t.phase === phase.id);
            const covered = techs.filter(t => statusMap[t.id]?.status).length;
            const pct     = techs.length ? covered / techs.length : 0;

            return (
              <div key={phase.id} className="phase-card" style={{ borderColor: phase.color }}>
                <div className="phase-card-header">
                  <div className="phase-card-header-left">
                    <span className="phase-dot" style={{ backgroundColor: phase.color }} />
                    <h2 className="text-sans-bold-15">{phase.name}</h2>
                    <div className="phase-progress-bar">
                      <div className="phase-progress-fill"
                        style={{ backgroundColor: phase.color, width: `${pct * 100}%` }} />
                    </div>
                  </div>
                  <span className="text-sans-12 text-secondary">{covered} / {techs.length}</span>
                </div>

                <div className="technique-grid">
                  {techs.map(tech => {
                    const det  = statusMap[tech.id] ?? { status: 'none' };
                    const s    = STATUS_STYLES[det.status] ?? STATUS_STYLES.none;
                    const rule = det.rule ?? (det.status === 'none' ? 'Not run' : det.status);
                    return (
                      <div key={tech.id} className="technique-card"
                        style={{ borderColor: s.border, backgroundColor: s.bg }}>
                        <div className="text-mono-sb-10" style={{ color: s.text }}>{tech.id}</div>
                        <div className="text-sans-12" style={{ marginTop: 4 }}>{tech.name}</div>
                        <div className="technique-tag text-mono-10"
                          style={{ backgroundColor: s.tag, color: s.text }}>
                          {rule}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
