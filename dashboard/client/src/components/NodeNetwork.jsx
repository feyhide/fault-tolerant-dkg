import Icon from './Icon';
import ShortKey from './ShortKey';

export default function NodeNetwork({ state, busy, onToggleNode }) {
  return (
    <section className="panel network-panel" id="network">
      <div className="panel-heading"><div><div className="eyebrow">TOPOLOGY</div><h2>Node network</h2><p>Each participant owns its private share and signs locally.</p></div><div className="network-legend"><span><i className="legend-dot online"/>Online</span><span><i className="legend-dot offline"/>Offline</span></div></div>
      {state.nodes.length ? <>
        <div className="mesh-label"><span className="mesh-line"/>FULL MESH · LOCAL TCP<span className="mesh-line"/></div>
        <div className="node-grid">
          {state.nodes.map((node, index) => {
            const ejected = node.ejected || state.dkg.ejected.includes(node.id);
            return <article className={`node-card ${node.status !== 'online' ? 'node-offline' : ''} ${ejected ? 'node-ejected' : ''}`} key={node.id}>
              <div className="node-top"><div className="node-symbol">N<span>{String(node.id).padStart(2, '0')}</span></div><span className={`node-status ${ejected ? 'is-ejected' : node.status === 'online' ? 'is-online' : 'is-offline'}`}><i/> {ejected ? 'ejected' : node.status}</span></div>
              <div className="node-name">Node {String(node.id).padStart(2, '0')}</div>
              <div className="node-meta"><span>127.0.0.1</span><span>:{node.port}</span></div>
              <div className="node-share"><span>Private share</span><strong>{node.hasShare ? <><i className="share-lock"/> Held locally</> : ejected ? 'Excluded this round' : 'Not initialized'}</strong></div>
              <button className={`node-toggle ${node.status === 'online' ? '' : 'restore'}`} disabled={busy} onClick={() => onToggleNode(node)}>{node.status === 'online' ? 'Take offline' : 'Bring online'}</button>
              {index < state.nodes.length - 1 && <span className="node-connector"/>}
            </article>;
          })}
        </div>
        {state.dkg.publicKey && <div className="public-key-row"><div><span className="key-orb"><Icon name="key" size={15}/></span><div><strong>Group public key</strong><small className="mono"><ShortKey value={state.dkg.publicKey}/></small></div></div><span className="public-chip">PUBLIC</span></div>}
      </> : <div className="empty-network"><div className="empty-orbit"><Icon name="network" size={25}/></div><strong>No nodes are running</strong><span>Start a local cluster to view the participant topology.</span></div>}
    </section>
  );
}
