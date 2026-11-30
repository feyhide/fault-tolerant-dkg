import Icon from './Icon';

export default function Metrics({ state, canSign, busy }) {
  return (
    <section className="metric-grid" aria-label="Cluster summary">
      <article className="metric-card"><div className="metric-icon mint"><Icon name="network"/></div><div className="metric-caption">Node availability</div><div className="metric-line"><strong>{state.onlineNodes}<small> / {state.config.totalNodes}</small></strong><span className="metric-tag">{state.clusterRunning ? 'Live' : 'Stopped'}</span></div><div className="metric-foot">TCP participants in this session</div></article>
      <article className="metric-card"><div className="metric-icon blue"><Icon name="shield"/></div><div className="metric-caption">Signing threshold</div><div className="metric-line"><strong>{state.config.threshold}<small> of {state.config.totalNodes}</small></strong><span className={`metric-tag ${canSign ? 'tag-green' : ''}`}>{canSign ? 'Available' : 'Locked'}</span></div><div className="metric-foot">Minimum shares required to sign</div></article>
      <article className="metric-card"><div className="metric-icon violet"><Icon name="key"/></div><div className="metric-caption">Qualified dealers</div><div className="metric-line"><strong>{state.dkg.contributors.length || '—'}<small>{state.dkg.complete ? ` / ${state.config.totalNodes}` : ' pending'}</small></strong><span className="metric-tag">{state.dkg.complete ? 'Finalized' : 'Not run'}</span></div><div className="metric-foot">Contributions included in the group key</div></article>
      <article className="metric-card"><div className="metric-icon amber"><Icon name="pulse"/></div><div className="metric-caption">Protocol status</div><div className="metric-line"><strong className="status-value">{busy ? 'In progress' : state.dkg.complete ? 'Operational' : 'Standby'}</strong><span className="metric-tag">{busy ? 'Running' : 'Idle'}</span></div><div className="metric-foot">{busy ? state.job.phase : 'Ready for an operation'}</div></article>
    </section>
  );
}
