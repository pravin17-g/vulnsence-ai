function EvidenceChips({ evidence, matchStatus }) {
  const chips = []
  if (evidence.kev) chips.push({ label: 'KEV — confirmed exploitation', ok: true })
  if (evidence.epss != null) chips.push({ label: `EPSS ${(evidence.epss * 100).toFixed(0)}%`, ok: evidence.epss >= 0.2 })
  if (evidence.cvss != null) chips.push({ label: `CVSS ${evidence.cvss}`, ok: evidence.cvss >= 7 })
  chips.push({ label: matchStatus === 'AFFECTED' ? 'Version confirmed affected' : matchStatus, ok: matchStatus === 'AFFECTED' })
  return (
    <div className="evidence-row">
      {chips.map((c, i) => (
        <span className="evidence-chip" key={i}>
          <span className="check">{c.ok ? '✓' : '•'}</span> {c.label}
        </span>
      ))}
    </div>
  )
}

function ScoreLedger({ signals }) {
  return (
    <div className="ledger">
      {signals.map((s, i) => (
        <div className="ledger-row" key={i}>
          <div className="ledger-name">
            {s.name}: {String(s.value)}
            {s.detail ? <span className="ledger-detail">{s.detail}</span> : null}
          </div>
          <div className={`ledger-points ${s.points > 0 ? 'pos' : 'zero'}`}>
            {s.points > 0 ? `+${s.points}` : '0'}
          </div>
        </div>
      ))}
    </div>
  )
}

export default function ResultCard({ result }) {
  const ev = result.evidence
  return (
    <div className={`result-card p-${result.priority}`}>
      <div className="result-head">
        <div>
          <div className="result-rank">#{result.rank}</div>
          <div className="result-cve">{result.cve}</div>
          <div className="result-title">{result.affected_product}</div>
        </div>
        <span className={`priority-badge ${result.priority}`}>{result.priority}</span>
      </div>

      <div className="result-body">
        <div className="meta-grid">
          <div className="meta-item">
            <div className="label">Matched technology</div>
            <div className="value">{result.matched_technology}</div>
          </div>
          <div className="meta-item">
            <div className="label">Installed version</div>
            <div className="value">{result.installed_version}</div>
          </div>
          <div className="meta-item">
            <div className="label">Version status</div>
            <div className="value">{result.match_status}</div>
          </div>
          {result.service && (
            <div className="meta-item">
              <div className="label">Linked service</div>
              <div className="value">{result.service.name} ({result.service.importance})</div>
            </div>
          )}
        </div>

        <div className="why-block">
          <div className="label">
            Why it matters
            {result.ai_explanation && <span className="ai-tag">{result.ai_explanation.generated_by?.startsWith('ollama') ? 'AI-PHRASED' : 'TEMPLATE'}</span>}
          </div>
          <p>{result.ai_explanation?.why_it_matters || result.match_reason}</p>
        </div>

        <EvidenceChips evidence={ev} matchStatus={result.match_status} />

        <div className="score-line">
          <div>
            <div className="label" style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--text-lo)', marginBottom: 2 }}>RISK SCORE</div>
            <div className="score-value">{result.score}<span style={{ fontSize: 13, color: 'var(--text-lo)' }}> / 100</span></div>
          </div>
          <span className={`confidence-tag confidence-${result.confidence}`}>CONFIDENCE: {result.confidence}</span>
        </div>
        {result.confidence_detail && (
          <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--text-lo)' }}>{result.confidence_detail}</p>
        )}

        <details className="breakdown">
          <summary>Why this score? ({result.signals.length} signals)</summary>
          <ScoreLedger signals={result.signals} />
        </details>

        <div className="next-step-box">
          <div className="label">Next step</div>
          <p>{result.ai_explanation?.next_step || 'Verify installed version and review vendor security guidance.'}</p>
        </div>

        <div className="source-line">
          <span>
            Source: {result.source} · Published: {ev.published_date} · Updated: {ev.updated_date}
          </span>
          {ev.reference_url ? (
            <a href={ev.reference_url} target="_blank" rel="noreferrer">View source →</a>
          ) : (
            <span>Source URL unavailable in supplied data.</span>
          )}
        </div>
      </div>
    </div>
  )
}
