import { useCallback, useEffect, useMemo, useState } from 'react';

const initialState = {
  config: { totalNodes: 5, threshold: 3 },
  clusterRunning: false,
  onlineNodes: 0,
  availableSigners: 0,
  canSign: false,
  nodes: [],
  dkg: { complete: false, publicKey: null, contributors: [], ejected: [], unavailable: [] },
  signature: null,
  job: { state: 'idle', phase: null, error: null },
  events: [],
};

async function request(path, body) {
  const response = await fetch(path, body ? {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  } : undefined);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'Request failed');
  return payload;
}

function Icon({ name, size = 18 }) {
  const common = { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.7, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true };
  const paths = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
    network: <><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="m10.8 7.2-4.6 8.5m7-8.5 4.6 8.5M7.5 18h9"/></>,
    key: <><circle cx="8" cy="15" r="4"/><path d="m11 12 8-8 2 2-2 2 1 1-2 2-1-1-3 3"/></>,
    pulse: <><path d="M3 12h4l2.2-6 4.2 12 2.2-6H21"/></>,
    shield: <><path d="M12 3 20 6v5c0 5-3.4 8.2-8 10-4.6-1.8-8-5-8-10V6l8-3Z"/><path d="m9 12 2 2 4-4"/></>,
    play: <path d="m8 5 11 7-11 7V5Z"/>,
    stop: <><rect x="5" y="5" width="14" height="14" rx="2"/></>,
    plus: <><path d="M12 5v14M5 12h14"/></>,
    arrow: <><path d="M5 12h14m-6-6 6 6-6 6"/></>,
    check: <path d="m5 12 4 4L19 6"/>,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    shieldOff: <><path d="M12 3 20 6v5c0 5-3.4 8.2-8 10-4.6-1.8-8-5-8-10V6l8-3Z"/><path d="m9 9 6 6m0-6-6 6"/></>,
    copy: <><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></>,
    alert: <><path d="M12 3 2.8 19h18.4L12 3Z"/><path d="M12 9v4m0 3h.01"/></>,
    refresh: <><path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.6 9A7 7 0 0 1 18 6.5L20 12M4 12l2 5.5A7 7 0 0 0 18.4 15"/></>,
  };
  return <svg {...common}>{paths[name] || paths.grid}</svg>;
}

function ShortKey({ value }) {
  if (!value) return <span className="muted">Not generated</span>;
  return <span className="mono">{value.slice(0, 12)}…{value.slice(-8)}</span>;
}

function MiniChart({ title, subtitle, data, labelKey, valueKey, accent, unit }) {
  const width = 440;
  const height = 170;
  const pad = { top: 12, right: 16, bottom: 30, left: 42 };
  const max = Math.max(...data.map((point) => point[valueKey]), 1) * 1.12;
  const x = (index) => pad.left + (index * (width - pad.left - pad.right)) / Math.max(data.length - 1, 1);
  const y = (value) => height - pad.bottom - (value / max) * (height - pad.top - pad.bottom);
  const points = data.map((point, index) => `${x(index)},${y(point[valueKey])}`).join(' ');
  return (
    <article className="chart-card">
      <div className="chart-heading"><div><h3>{title}</h3><p>{subtitle}</p></div><span className="chart-unit">{unit}</span></div>
      <svg className="chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={title}>
        {[0, 0.5, 1].map((fraction) => {
          const yPos = height - pad.bottom - fraction * (height - pad.top - pad.bottom);
          return <g key={fraction}><line x1={pad.left} y1={yPos} x2={width - pad.right} y2={yPos} className="chart-grid"/><text x={pad.left - 8} y={yPos + 4} className="chart-tick" textAnchor="end">{Math.round(max * fraction)}</text></g>;
        })}
        <polyline points={points} fill="none" stroke={accent} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
        {data.map((point, index) => <g key={point[labelKey]}><circle cx={x(index)} cy={y(point[valueKey])} r="4" fill={accent}/><text x={x(index)} y={height - 8} className="chart-tick" textAnchor="middle">{point[labelKey]}</text></g>)}
      </svg>
    </article>
  );
}

export default function App() {
  const [state, setState] = useState(initialState);
  const [benchmarks, setBenchmarks] = useState(null);
  const [apiError, setApiError] = useState('');
  const [actionError, setActionError] = useState('');
  const [nodesCount, setNodesCount] = useState(5);
  const [threshold, setThreshold] = useState(3);
  const [message, setMessage] = useState('Authorize Distributed Payment #1042');
  const [dealerId, setDealerId] = useState(1);
  const [receiverId, setReceiverId] = useState(2);
  const [activeTab, setActiveTab] = useState('protocol');
  const [copied, setCopied] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const next = await request('/api/state');
      setState(next);
      setNodesCount((current) => current === 5 && next.config.totalNodes !== 5 ? next.config.totalNodes : current);
      setThreshold((current) => current === 3 && next.config.threshold !== 3 ? next.config.threshold : current);
      setApiError('');
    } catch {
      setApiError('Dashboard API is offline. Start the local Python server to connect.');
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 900);
    request('/api/benchmarks').then(setBenchmarks).catch(() => {});
    return () => window.clearInterval(timer);
  }, [refresh]);

  const busy = state.job.state === 'running';
  const availableSigners = state.nodes.filter((node) => node.status === 'online' && node.hasShare).length;
  const canSign = state.dkg.complete && availableSigners >= state.config.threshold;
  const faultParticipantsOnline = state.nodes.some((node) => node.id === dealerId && node.status === 'online')
    && state.nodes.some((node) => node.id === receiverId && node.status === 'online');
  const dkgSeries = useMemo(() => (benchmarks?.dkg?.node_scaling || []).map((row) => ({
    nodes: row.total_nodes,
    latency: row.execution_time_ms,
  })), [benchmarks]);
  const signingSeries = useMemo(() => (benchmarks?.signing?.participant_scaling || []).map((row) => ({
    signers: row.participant_count,
    latency: row.execution_time_ms,
  })), [benchmarks]);

  async function act(path, body) {
    setActionError('');
    try {
      const payload = await request(path, body);
      if (payload.state) setState(payload.state);
      return payload;
    } catch (error) {
      setActionError(error.message);
      return null;
    }
  }

  async function toggleNode(node) {
    await act('/api/node/status', { nodeId: node.id, status: node.status === 'online' ? 'offline' : 'online' });
  }

  async function copySignature() {
    if (!state.signature?.encoded) return;
    await navigator.clipboard.writeText(state.signature.encoded);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  }

  function navigate(id) {
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  const phases = [
    ['polynomial', 'Polynomial generation'],
    ['commitment', 'Commitment broadcast'],
    ['shares', 'Private share delivery'],
    ['verify', 'Feldman verification'],
    ['qualify', 'Dealer qualification'],
    ['finalize', 'Local share finalization'],
  ];
  const phaseIndex = state.job.phase?.toLowerCase().includes('polynomial') ? 0
    : state.job.phase?.toLowerCase().includes('commit') ? 1
      : state.job.phase?.toLowerCase().includes('distribut') ? 2
        : state.job.phase?.toLowerCase().includes('verif') ? 3
          : state.job.phase?.toLowerCase().includes('qualif') ? 4
            : state.job.phase?.toLowerCase().includes('finaliz') ? 5 : -1;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup"><div className="brand-mark"><span /></div><div><strong>frostline</strong><small>THRESHOLD LAB</small></div></div>
        <div className="side-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">
          <button className="nav-item selected" onClick={() => navigate('overview')}><Icon name="grid"/>Overview</button>
          <button className="nav-item" onClick={() => navigate('network')}><Icon name="network"/>Node network<span className="nav-count">{state.nodes.length || '—'}</span></button>
          <button className="nav-item" onClick={() => navigate('operations')}><Icon name="key"/>Protocol controls</button>
          <button className="nav-item" onClick={() => navigate('benchmarks')}><Icon name="pulse"/>Benchmarks</button>
        </nav>

        <div className="sidebar-rule" />
        <div className="side-label">LOCAL CLUSTER</div>
        <div className="cluster-state"><span className={`status-dot ${state.clusterRunning ? 'green' : 'gray'}`} />{state.clusterRunning ? 'Cluster running' : 'Cluster stopped'}</div>
        <div className="config-form">
          <label>Participants <select value={nodesCount} disabled={state.clusterRunning || busy} onChange={(event) => setNodesCount(Number(event.target.value))}>{[3, 4, 5, 6, 7, 8, 9, 10].map((value) => <option key={value}>{value}</option>)}</select></label>
          <label>Signing threshold <select value={threshold} disabled={state.clusterRunning || busy} onChange={(event) => setThreshold(Number(event.target.value))}>{Array.from({ length: nodesCount - 1 }, (_, index) => index + 2).map((value) => <option key={value}>{value}</option>)}</select></label>
          {!state.clusterRunning ? <button className="button primary full" onClick={() => act('/api/cluster/start', { totalNodes: nodesCount, threshold })}><Icon name="play"/>Start cluster</button>
            : <button className="button outline-dark full" disabled={busy} onClick={() => act('/api/cluster/stop')}><Icon name="stop"/>Stop cluster</button>}
        </div>
        <div className="sidebar-spacer" />
        <div className="sidebar-note"><Icon name="shield"/><div><strong>Keys stay local</strong><p>Shares and FROST nonces never leave their node objects.</p></div></div>
        <div className="sidebar-footer"><span className="local-lock"><Icon name="shield" size={13}/> Loopback only</span><span>v1.0 · Python + React</span></div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><span className="crumb-sep">/</span><strong>Control room</strong></div>
          <div className="topbar-right"><span className="simulation-pill"><span className="status-dot green"/>Local simulation</span><div className="avatar">DK</div></div>
        </header>

        <div className="page-wrap">
          {apiError && <div className="banner error-banner"><Icon name="alert"/><div><strong>Backend not connected</strong><span>{apiError} Run <code>python dashboard/server.py</code>.</span></div></div>}
          {actionError && <div className="banner error-banner"><Icon name="alert"/><div><strong>Action could not run</strong><span>{actionError}</span></div><button aria-label="Dismiss" onClick={() => setActionError('')}>×</button></div>}

          <section className="page-heading">
            <div><div className="eyebrow">DISTRIBUTED KEY GENERATION · THRESHOLD SCHNORR</div><h1>Control room</h1><p>Observe the network, run a DKG ceremony, and request a threshold signature.</p></div>
            <div className={`session-badge ${state.dkg.complete ? 'ready' : ''}`}><span className="status-dot"/>{state.dkg.complete ? 'Key ready' : 'Awaiting ceremony'}</div>
          </section>

          <section className="metric-grid" aria-label="Cluster summary">
            <article className="metric-card"><div className="metric-icon mint"><Icon name="network"/></div><div className="metric-caption">Node availability</div><div className="metric-line"><strong>{state.onlineNodes}<small> / {state.config.totalNodes}</small></strong><span className="metric-tag">{state.clusterRunning ? 'Live' : 'Stopped'}</span></div><div className="metric-foot">TCP participants in this session</div></article>
            <article className="metric-card"><div className="metric-icon blue"><Icon name="shield"/></div><div className="metric-caption">Signing threshold</div><div className="metric-line"><strong>{state.config.threshold}<small> of {state.config.totalNodes}</small></strong><span className={`metric-tag ${canSign ? 'tag-green' : ''}`}>{canSign ? 'Available' : 'Locked'}</span></div><div className="metric-foot">Minimum shares required to sign</div></article>
            <article className="metric-card"><div className="metric-icon violet"><Icon name="key"/></div><div className="metric-caption">Qualified dealers</div><div className="metric-line"><strong>{state.dkg.contributors.length || '—'}<small>{state.dkg.complete ? ` / ${state.config.totalNodes}` : ' pending'}</small></strong><span className="metric-tag">{state.dkg.complete ? 'Finalized' : 'Not run'}</span></div><div className="metric-foot">Contributions included in the group key</div></article>
            <article className="metric-card"><div className="metric-icon amber"><Icon name="pulse"/></div><div className="metric-caption">Protocol status</div><div className="metric-line"><strong className="status-value">{busy ? 'In progress' : state.dkg.complete ? 'Operational' : 'Standby'}</strong><span className="metric-tag">{busy ? 'Running' : 'Idle'}</span></div><div className="metric-foot">{busy ? state.job.phase : 'Ready for an operation'}</div></article>
          </section>

          <section className="content-grid">
            <div className="primary-column">
              <section className="panel network-panel" id="network">
                <div className="panel-heading"><div><div className="eyebrow">TOPOLOGY</div><h2>Node network</h2><p>Each participant owns its private share and signs locally.</p></div><div className="network-legend"><span><i className="legend-dot online"/>Online</span><span><i className="legend-dot offline"/>Offline</span></div></div>
                {state.nodes.length ? <>
                  <div className="mesh-label"><span className="mesh-line"/>FULL MESH · LOCAL TCP<span className="mesh-line"/></div>
                  <div className="node-grid">
                    {state.nodes.map((node, index) => { const ejected = node.ejected || state.dkg.ejected.includes(node.id); return <article className={`node-card ${node.status !== 'online' ? 'node-offline' : ''} ${ejected ? 'node-ejected' : ''}`} key={node.id}>
                      <div className="node-top"><div className="node-symbol">N<span>{String(node.id).padStart(2, '0')}</span></div><span className={`node-status ${ejected ? 'is-ejected' : node.status === 'online' ? 'is-online' : 'is-offline'}`}><i/> {ejected ? 'ejected' : node.status}</span></div>
                      <div className="node-name">Node {String(node.id).padStart(2, '0')}</div>
                      <div className="node-meta"><span>127.0.0.1</span><span>:{node.port}</span></div>
                      <div className="node-share"><span>Private share</span><strong>{node.hasShare ? <><i className="share-lock"/> Held locally</> : ejected ? 'Excluded this round' : 'Not initialized'}</strong></div>
                      <button className={`node-toggle ${node.status === 'online' ? '' : 'restore'}`} disabled={busy} onClick={() => toggleNode(node)}>{node.status === 'online' ? 'Take offline' : 'Bring online'}</button>
                      {index < state.nodes.length - 1 && <span className="node-connector"/>}
                    </article>; })}
                  </div>
                  {state.dkg.publicKey && <div className="public-key-row"><div><span className="key-orb"><Icon name="key" size={15}/></span><div><strong>Group public key</strong><small className="mono"><ShortKey value={state.dkg.publicKey}/></small></div></div><span className="public-chip">PUBLIC</span></div>}
                </> : <div className="empty-network"><div className="empty-orbit"><Icon name="network" size={25}/></div><strong>No nodes are running</strong><span>Start a local cluster to view the participant topology.</span></div>}
              </section>

              <section className="panel operations-panel" id="operations">
                <div className="panel-heading"><div><div className="eyebrow">OPERATIONS</div><h2>Protocol controls</h2><p>Run the key ceremony, sign a message, or test fault handling.</p></div><span className="lab-mode"><Icon name="shield" size={14}/> Demo mode</span></div>
                <div className="tabs" role="tablist">
                  <button className={activeTab === 'protocol' ? 'active' : ''} onClick={() => setActiveTab('protocol')}><Icon name="key"/>Key ceremony</button>
                  <button className={activeTab === 'sign' ? 'active' : ''} onClick={() => setActiveTab('sign')}><Icon name="shield"/>Threshold sign</button>
                  <button className={activeTab === 'fault' ? 'active' : ''} onClick={() => setActiveTab('fault')}><Icon name="alert"/>Fault lab</button>
                </div>
                <div className="tab-content">
                  {activeTab === 'protocol' && <div className="operation-layout"><div className="operation-copy"><span className="step-number">01</span><div><h3>Distributed key generation</h3><p>Every online node creates a polynomial, broadcasts Feldman commitments, sends private shares over TCP, and verifies received shares before local finalization.</p><div className="operation-facts"><span><Icon name="network"/>TCP commitment + share exchange</span><span><Icon name="shield"/>No central private key</span></div></div></div><div className="operation-action"><button className="button primary" disabled={!state.clusterRunning || busy} onClick={() => act('/api/dkg/run')}><Icon name="play"/>{state.dkg.complete ? 'Run new ceremony' : 'Run DKG ceremony'}<Icon name="arrow" size={16}/></button><small>{!state.clusterRunning ? 'Start the cluster first' : state.dkg.complete ? 'A new run replaces the current demo key' : 'Usually takes a few seconds'}</small></div></div>}
                  {activeTab === 'sign' && <div className="sign-form"><label htmlFor="message">Message to sign</label><textarea id="message" value={message} maxLength={4096} onChange={(event) => setMessage(event.target.value)} placeholder="Type a message"/><div className="form-meta"><span>{message.length} / 4096 characters</span><span>{availableSigners} eligible · {state.config.threshold} required</span></div><div className="sign-action"><button className="button primary" disabled={!canSign || busy || !message.trim()} onClick={() => act('/api/sign', { message })}><Icon name="key"/>Create threshold signature<Icon name="arrow" size={16}/></button><span className="safe-note"><Icon name="shield" size={13}/>Signing shares stay on each node</span></div></div>}
                  {activeTab === 'fault' && <div className="fault-lab"><div className="fault-intro"><span className="fault-icon"><Icon name="alert"/></span><div><h3>Invalid-share injection</h3><p>Run a fresh DKG with one corrupted share. The receiver rejects it and the dealer is excluded from the qualified set.</p></div></div><div className="fault-controls"><label>Dealer<select value={dealerId} onChange={(event) => { const next = Number(event.target.value); setDealerId(next); if (next === receiverId) setReceiverId(next === 1 ? 2 : 1); }}>{Array.from({ length: state.config.totalNodes }, (_, index) => index + 1).map((id) => <option key={id} value={id}>Node {String(id).padStart(2, '0')}{state.nodes.find((node) => node.id === id && node.status !== 'online') ? ' · offline' : ''}</option>)}</select></label><Icon name="arrow" size={16}/><label>Receiver<select value={receiverId} onChange={(event) => setReceiverId(Number(event.target.value))}>{Array.from({ length: state.config.totalNodes }, (_, index) => index + 1).filter((id) => id !== dealerId).map((id) => <option key={id} value={id}>Node {String(id).padStart(2, '0')}{state.nodes.find((node) => node.id === id && node.status !== 'online') ? ' · offline' : ''}</option>)}</select></label><button className="button danger" disabled={!state.clusterRunning || busy || dealerId === receiverId || !faultParticipantsOnline} onClick={() => act('/api/dkg/attack', { dealerId, receiverId })}><Icon name="alert"/>Inject and run DKG</button></div><div className="fault-note"><Icon name="shield" size={14}/>A missing share is treated as unavailable; only a present invalid share triggers ejection.</div></div>}
                </div>
                {busy && <div className="progress-area"><div className="progress-head"><span className="spinner"/><div><strong>{state.job.name}</strong><small>{state.job.phase || 'Working…'}</small></div><span className="running-label">RUNNING</span></div>
                  {state.job.name?.toLowerCase().includes('dkg') && <div className="phase-track">{phases.map((phase, index) => <div className={`phase ${index < phaseIndex ? 'done' : index === phaseIndex ? 'current' : ''}`} key={phase[0]}><span>{index < phaseIndex ? <Icon name="check" size={12}/> : index + 1}</span><small>{phase[1]}</small></div>)}</div>}
                </div>}
                {state.job.state === 'failed' && state.job.error && <div className="job-error"><Icon name="alert" size={15}/>{state.job.error}</div>}
              </section>

              <section className="panel benchmark-panel" id="benchmarks">
                <div className="panel-heading"><div><div className="eyebrow">MEASURED RESULTS</div><h2>Performance snapshots</h2><p>Stored benchmark results from the in-process research run.</p></div><span className="source-pill">{benchmarks?.metadata?.python_version || 'Python'} · 5–10 trials</span></div>
                {dkgSeries.length && signingSeries.length ? <div className="chart-grid"><MiniChart title="DKG execution" subtitle="Participant count vs mean local run time" data={dkgSeries} labelKey="nodes" valueKey="latency" accent="#1b9b87" unit="ms"/><MiniChart title="FROST signing" subtitle="Signer threshold vs mean signing time" data={signingSeries} labelKey="signers" valueKey="latency" accent="#7163c6" unit="ms"/></div> : <div className="chart-placeholder">Load stored benchmark results to see charts.</div>}
                <div className="benchmark-foot"><Icon name="alert" size={14}/>These timings are in-process and do not represent network latency.</div>
              </section>
            </div>

            <aside className="secondary-column">
              <section className="panel flow-panel">
                <div className="panel-heading compact"><div><div className="eyebrow">CEREMONY</div><h2>Protocol flow</h2></div><span className={`flow-state ${state.dkg.complete ? 'complete' : ''}`}>{state.dkg.complete ? 'COMPLETE' : busy ? 'ACTIVE' : 'READY'}</span></div>
                <div className="flow-list">
                  {phases.map(([key, label], index) => {
                    const completed = state.dkg.complete || (state.dkg.contributors.length && index < 5);
                    const current = busy && phaseIndex === index;
                    return <div className={`flow-step ${completed ? 'complete' : ''} ${current ? 'current' : ''}`} key={key}><div className="flow-marker">{completed ? <Icon name="check" size={13}/> : current ? <span className="flow-pulse"/> : index + 1}</div><div><strong>{label}</strong><small>{index === 0 ? 'Node-local secret polynomials' : index === 1 ? 'Public coefficient commitments' : index === 2 ? 'Private peer-to-peer shares' : index === 3 ? 'Feldman EC equation checks' : index === 4 ? 'Exclude invalid contributions' : 'Shares remain on participants'}</small></div></div>;
                  })}
                </div>
                <div className="threshold-meter"><div className="meter-head"><span>Threshold readiness</span><strong>{availableSigners}<small> / {state.config.threshold}</small></strong></div><div className="meter-track"><span style={{ width: `${Math.min((availableSigners / Math.max(state.config.threshold, 1)) * 100, 100)}%` }}/></div><small>{availableSigners >= state.config.threshold ? 'Enough online nodes with key shares' : `${state.config.threshold - availableSigners} more eligible node${state.config.threshold - availableSigners === 1 ? '' : 's'} needed`}</small></div>
              </section>

              <section className="panel signature-panel">
                <div className="panel-heading compact"><div><div className="eyebrow">OUTPUT</div><h2>Latest signature</h2></div>{state.signature && <span className={`validity ${state.signature.valid ? 'valid' : 'invalid'}`}><Icon name={state.signature.valid ? 'check' : 'alert'} size={13}/>{state.signature.valid ? 'Verified' : 'Invalid'}</span>}</div>
                {state.signature ? <><div className="signed-message"><span>MESSAGE</span><p>{state.signature.message}</p></div><div className="signature-code"><div><span>FROST SIGNATURE · 65 BYTES</span><code>{state.signature.encoded.match(/.{1,32}/g)?.join('\n')}</code></div><button title="Copy signature" onClick={copySignature}><Icon name={copied ? 'check' : 'copy'} size={15}/></button></div><div className="signer-list"><span>PARTICIPANTS</span><div>{state.signature.participants.map((id) => <span className="signer-avatar" key={id}>N{id}</span>)}<small>{state.signature.participants.length} shares aggregated</small></div></div><button className="verify-button" onClick={() => act('/api/verify', {})}><Icon name="shield" size={15}/>Verify again<Icon name="arrow" size={14}/></button></>
                  : <div className="signature-empty"><div className="signature-empty-icon"><Icon name="key" size={19}/></div><strong>No signature yet</strong><span>Complete DKG, then sign a message with the active threshold.</span></div>}
              </section>

              <section className="panel activity-panel" id="activity">
                <div className="panel-heading compact"><div><div className="eyebrow">LIVE TRACE</div><h2>Activity</h2></div><span className="live-mark"><i/>LIVE</span></div>
                <div className="event-list">{state.events.length ? state.events.slice(0, 8).map((event) => <div className="event-row" key={event.id}><span className={`event-icon ${event.kind}`}><Icon name={event.kind === 'success' ? 'check' : event.kind === 'error' ? 'alert' : event.kind === 'protocol' ? 'pulse' : event.kind === 'warning' ? 'shieldOff' : 'clock'} size={13}/></span><div><p>{event.message}</p><time>{new Date(event.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</time></div></div>) : <div className="activity-empty">Events will appear here as you run the protocol.</div>}</div>
              </section>

              <div className="security-note"><Icon name="shield" size={16}/><p><strong>Local research demo</strong><br/>The API binds to 127.0.0.1. For production use, run isolated workers with the mutual-TLS deployment path.</p></div>
            </aside>
          </section>
          <footer className="page-footer"><span>Fault-Tolerant DKG & Threshold Signatures</span><span>Local controller · Private shares stay node-local</span></footer>
        </div>
      </main>
    </div>
  );
}
