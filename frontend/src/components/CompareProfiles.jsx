import { useState } from 'react'
import { api } from '../api'

export default function CompareProfiles({ profiles }) {
  const [idA, setIdA] = useState(profiles[0]?.id)
  const [idB, setIdB] = useState(profiles[1]?.id || profiles[0]?.id)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const run = async () => {
    setLoading(true)
    setError(null)
    try {
      const r = await api.compare(idA, idB, 5)
      setData(r)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  const changedCves = data?.diff.filter((d) => d.changed) || []

  return (
    <div className="panel panel-pad">
      <div className="section-title">Cross-profile demonstration</div>
      <h2 style={{ marginTop: 0 }}>Compare two organisation profiles</h2>
      <p style={{ color: 'var(--text-md)', fontSize: 14, maxWidth: 640, lineHeight: 1.6 }}>
        The same vulnerability dataset produces a different Top 5 for each organisation,
        because ranking depends on what that organisation actually runs, how exposed it is,
        and which services matter to it.
      </p>

      <div className="btn-row" style={{ marginTop: 18 }}>
        <select value={idA} onChange={(e) => setIdA(e.target.value)} style={selectStyle}>
          {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <span style={{ color: 'var(--text-lo)', fontFamily: 'var(--mono)' }}>vs</span>
        <select value={idB} onChange={(e) => setIdB(e.target.value)} style={selectStyle}>
          {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <button className="btn btn-primary" onClick={run} disabled={loading}>
          {loading ? 'Comparing…' : 'Compare'}
        </button>
      </div>

      {error && <div className="error-box">{error}</div>}

      {data && (
        <>
          <div className="compare-columns">
            <div>
              <div className="compare-col-title">{data.profile_a.name}</div>
              <div className="compare-list">
                {data.profile_a.result.top_results.map((r) => (
                  <div className="compare-row" key={r.cve}>
                    <span className="rank-num">#{r.rank}</span>
                    <span>{r.cve}</span>
                    <span className={`priority-badge ${r.priority}`}>{r.priority}</span>
                  </div>
                ))}
                {data.profile_a.result.top_results.length === 0 && (
                  <div style={{ padding: 16, color: 'var(--text-lo)', fontSize: 13 }}>No matching candidates.</div>
                )}
              </div>
            </div>
            <div>
              <div className="compare-col-title">{data.profile_b.name}</div>
              <div className="compare-list">
                {data.profile_b.result.top_results.map((r) => (
                  <div className="compare-row" key={r.cve}>
                    <span className="rank-num">#{r.rank}</span>
                    <span>{r.cve}</span>
                    <span className={`priority-badge ${r.priority}`}>{r.priority}</span>
                  </div>
                ))}
                {data.profile_b.result.top_results.length === 0 && (
                  <div style={{ padding: 16, color: 'var(--text-lo)', fontSize: 13 }}>No matching candidates.</div>
                )}
              </div>
            </div>
          </div>

          <div className="diff-table">
            <div className="diff-row header">
              <span>CVE</span>
              <span>{data.profile_a.name}</span>
              <span>{data.profile_b.name}</span>
            </div>
            {data.diff.map((d) => (
              <div className={`diff-row${d.changed ? ' changed' : ''}`} key={d.cve}>
                <span>{d.cve}</span>
                <span>{typeof d.profile_a_rank === 'number' ? `#${d.profile_a_rank}` : d.profile_a_rank}</span>
                <span>{typeof d.profile_b_rank === 'number' ? `#${d.profile_b_rank}` : d.profile_b_rank}</span>
              </div>
            ))}
          </div>

          {changedCves.length > 0 && (
            <div className="diff-note">
              The ranking changed because <strong>{data.profile_a.name}</strong> and{' '}
              <strong>{data.profile_b.name}</strong> declare different technologies, exposure
              settings, and service importance — {changedCves.length} vulnerabilit{changedCves.length === 1 ? 'y' : 'ies'} moved
              rank or relevance between the two profiles as a direct result.
            </div>
          )}
        </>
      )}
    </div>
  )
}

const selectStyle = {
  background: 'var(--bg-2)', color: 'var(--text-hi)', border: '1px solid var(--line)',
  borderRadius: 8, padding: '10px 12px', fontFamily: 'var(--mono)', fontSize: 13,
}
