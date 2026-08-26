export default function SummaryCards({ stats }) {
  if (!stats) return null
  const items = [
    { label: 'Analysed', value: stats.total_vulnerabilities_analyzed, cls: '' },
    { label: 'Matched', value: stats.total_matched_candidates, cls: '' },
    { label: 'Urgent', value: stats.urgent, cls: 'urgent' },
    { label: 'High', value: stats.high, cls: 'high' },
    { label: 'Needs verification', value: stats.needs_verification, cls: 'verify' },
    { label: 'Excluded (version)', value: stats.excluded_not_affected, cls: '' },
  ]
  return (
    <div className="stats-grid">
      {items.map((it) => (
        <div key={it.label} className={`stat-card ${it.cls}`}>
          <div className="stat-value">{it.value}</div>
          <div className="stat-label">{it.label}</div>
        </div>
      ))}
    </div>
  )
}
