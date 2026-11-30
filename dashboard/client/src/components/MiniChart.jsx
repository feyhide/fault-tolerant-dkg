export default function MiniChart({ title, subtitle, data, labelKey, valueKey, accent, unit }) {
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
