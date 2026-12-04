import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { startCampaign } from '../api/campaigns';
import { TECHNIQUES, PHASES } from '../config/constants';
import './NewCampaign.css';


export default function NewCampaign() {
  const navigate = useNavigate();
  const { backendOnline, refreshHealth } = useApp();

  const [form, setForm] = useState({ target: '', port: '22', recv_port: '8081', name: '', yaml: '' });
  const [selected, setSelected] = useState(new Set());
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState(null);

  const toggle = (id) =>
    setSelected(prev => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });

  const togglePhase = (phaseId) => {
    const phaseTechs = TECHNIQUES.filter(t => t.phase === phaseId).map(t => t.id);
    const allOn = phaseTechs.every(id => selected.has(id));
    setSelected(prev => {
      const n = new Set(prev);
      phaseTechs.forEach(id => allOn ? n.delete(id) : n.add(id));
      return n;
    });
  };

  const handleLaunch = async () => {
    if (!form.target) { setError('Target IP / hostname is required.'); return; }
    if (!form.name)   { setError('Campaign name is required.'); return; }
    if (selected.size === 0) { setError('Select at least one stage.'); return; }
    setError(null);
    setLaunching(true);
    try {
    // After
      const stageIds = TECHNIQUES
        .filter(t => selected.has(t.id))
        .map(t => t.stage_id);               // ← now sends "port_scan", "ssh_brute_force" etc.

      await startCampaign({
        name:        form.name,
        target_ip:   form.target,            // IP only, no port appended
        ssh_port:    parseInt(form.port, 10) || 22,
        recv_port:   8081,                   // hardcode or add a form field if needed
        stages:      stageIds,
        yaml_preset: form.yaml || null,
      });
      await refreshHealth();   // update activeCampaign in context
      navigate('/');
    } catch (e) {
      setError(e.response?.data?.detail ?? e.message ?? 'Launch failed.');
    } finally {
      setLaunching(false);
    }
  };

  const handleSaveYaml = () => {
    const content = [
      `# MyTRE campaign: ${form.name || 'unnamed'}`,
      `target: "${form.target}:${form.port}"`,
      `stages:`,
      ...[...selected].map(id => `  - ${id}`),
    ].join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type: 'text/yaml' }));
    a.download = (form.name || 'campaign') + '.yaml';
    a.click();
  };

  return (
    <div className="ncampaign-page">
      <header className="page-topbar">
        <div className="page-topbar-left">
          <h1 className="text-sans-bold-16">New Campaign</h1>
          <span className="text-sans-13 text-secondary">— Configure &amp; launch</span>
        </div>
        {!backendOnline && (
          <span className="offline-pill text-mono-10">Backend offline</span>
        )}
      </header>

      <div className="ncampaign-body">
        <div className="ncampaign-inner">

          {/* Target */}
          <section className="panel">
            <div className="panel-header">
              <span className="panel-title text-sans-bold-13">Target configuration</span>
            </div>
            <div className="ncampaign-card-body">
              <div className="form-row">
                <div className="form-group" style={{ flex: 1 }}>
                  <label className="form-label text-sans-12">Target IP / hostname</label>
                  <input className="form-control text-sans-13" type="text"
                    placeholder="192.168.1.105"
                    value={form.target}
                    onChange={e => setForm(f => ({ ...f, target: e.target.value }))} />
                </div>
                <div className="form-group" style={{ width: 90 }}>
                  <label className="form-label text-sans-12">Port</label>
                  <input className="form-control text-sans-13" type="text"
                    value={form.port}
                    onChange={e => setForm(f => ({ ...f, port: e.target.value }))} />
                </div>
              </div>
              <div className="form-row">
                <div className="form-group" style={{ flex: 1 }}>
                  <label className="form-label text-sans-12">Campaign name</label>
                  <input className="form-control text-sans-13" type="text"
                    placeholder="homelab_full_chain"
                    value={form.name}
                    onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
                </div>
                <div className="form-group" style={{ flex: 1 }}>
                  <label className="form-label text-sans-12">YAML file (optional)</label>
                  <input className="form-control text-sans-13" type="text"
                    placeholder="homelab_integrated.yaml"
                    value={form.yaml}
                    onChange={e => setForm(f => ({ ...f, yaml: e.target.value }))} />
                </div>
              </div>
            </div>
          </section>

          {/* Stages */}
          <section className="panel">
            <div className="panel-header">
              <span className="panel-title text-sans-bold-13">Stages to run</span>
              <span className="panel-meta text-mono-11">{selected.size}/{TECHNIQUES.length} selected</span>
            </div>
            <div className="ncampaign-card-body">
              <div className="stage-list">
                {PHASES.map(phase => {
                  const techs  = TECHNIQUES.filter(t => t.phase === phase.id);
                  const allOn  = techs.every(t => selected.has(t.id));
                  const someOn = techs.some(t => selected.has(t.id));
                  return (
                    <div key={phase.id}>
                      {/* Phase header row */}
                      <div className="phase-header-row" onClick={() => togglePhase(phase.id)}>
                        <div className={`stage-checkbox ${allOn ? 'stage-checkbox--checked' : someOn ? 'stage-checkbox--partial' : ''}`}>
                          {allOn ? '✓' : someOn ? '–' : ''}
                        </div>
                        <span className="dot" style={{ width:8,height:8,borderRadius:4,backgroundColor:phase.color,flexShrink:0 }} />
                        <span className="text-sans-bold-13" style={{ color: phase.color }}>{phase.name}</span>
                        <span className="text-mono-10 text-secondary" style={{ marginLeft:'auto' }}>
                          {techs.filter(t => selected.has(t.id)).length}/{techs.length}
                        </span>
                      </div>
                      {/* Technique rows */}
                      {techs.map(tech => (
                        <div
                          key={tech.id}
                          className={`stage-item text-sans-13 ${selected.has(tech.id) ? 'stage-item--active' : ''}`}
                          onClick={() => toggle(tech.id)}
                        >
                          <div className={`stage-checkbox ${selected.has(tech.id) ? 'stage-checkbox--checked' : ''}`}>
                            {selected.has(tech.id) && '✓'}
                          </div>
                          <span className="stage-name">{tech.name}</span>
                          <span className="stage-id text-mono-11 text-secondary">{tech.id}</span>
                        </div>
                      ))}
                    </div>
                  );
                })}
              </div>
            </div>
          </section>

          {error && (
            <div className="error-banner text-sans-13">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ flexShrink: 0 }}>
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
              {error}
            </div>
          )}

          <div className="action-row">
            <button className="btn btn-secondary text-sans-13" onClick={handleSaveYaml}
              disabled={selected.size === 0}>
              Save as YAML
            </button>
            <button
              className="btn btn-primary text-sans-bold-13"
              onClick={handleLaunch}
              disabled={launching || !backendOnline}
              title={!backendOnline ? 'Backend offline' : ''}
            >
              {launching ? 'Launching…' : !backendOnline ? 'Backend offline' : 'Launch campaign'}
            </button>
          </div>

        </div>
      </div>
    </div>
  );
}
