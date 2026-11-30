export default function ShortKey({ value }) {
  if (!value) return <span className="muted">Not generated</span>;
  return <span className="mono">{value.slice(0, 12)}…{value.slice(-8)}</span>;
}
