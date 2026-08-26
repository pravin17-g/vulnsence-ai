import { useState } from 'react'
import { api } from '../api'

export default function NegativeTestPanel({ profiles }) {
  const [profileId, setProfileId] = useState('small-manufacturer')
  const [cve, setCve] = useState('CVE-2021-41773')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const run = async () => {
    setLoading(true)
    setError(null)
    try {
      const r = await api.negativeTest(profileId, cve)
      setResult(r)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="panel panel-pad">
      <div className="section-title">Mandatory demonstration</div>
      <h2 style={{ marginTop: 0 }}>Negative Test: high CVSS, wrong version</h2>
      <p style={{ color: 'var(--text-md)', fontSize: 14, lineHeight: 1.6, maxWidth: 640 }}>
        This proves the engine does not rank on CVSS alone. A vulnerability can carry a
        critical CVSS score and still be correctly excluded when the organisation's installed
        version falls outside the affected range.
      </p>

      <div className="btn-row" style={{ marginTop: 18 }}>
        <select
          value={profileId}
          onChange={(e) => setProfileId(e.target.value)}
          style={{ background: 'var(--bg-2)', color: 'var(--text-hi)', border: '1px solid var(--line)', borderRadius: 8, padding: '10px 12px', fontFamily: 'var(--mono)', fontSize: 13 }}
        >
          {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <select
          value={cve}
          onChange={(e) => setCve(e.target.value)}
          style={{ background: 'var(--bg-2)', color: 'var(--text-hi)', border: '1px solid var(--line)', borderRadius: 8, padding: '10px 12px', fontFamily: 'var(--mono)', fontSize: 13 }}
        >
          <option value="CVE-2021-41773">CVE-2021-41773 (Apache, CVSS 9.8, KEV)</option>
          <option value="CVE-2023-25690">CVE-2023-25690 (Apache, CVSS 9.8)</option>
        </select>
        <button className="btn btn-primary" onClick={run} disabled={loading}>
          {loading ? 'Running…' : 'Run Negative Test'}
        </button>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        result.found ? (
          <div className={`negtest-result ${result.decision.startsWith('EXCLUDED') ? 'excluded' : ''}`}>
            <div className={`negtest-verdict ${result.decision.startsWith('EXCLUDED') ? 'excluded' : ''}`}>
              {result.decision.startsWith('EXCLUDED') ? '✕ EXCLUDED — NOT RANKED' : '✓ INCLUDED'}
            </div>
            <div className="negtest-grid">
              <div>
                <div className="label">CVE</div>
                <div className="value">{result.cve}</div>
              </div>
              <div>
                <div className="label">CVSS score</div>
                <div className="value negtest-cvss">{result.cvss}</div>
              </div>
              <div>
                <div className="label">KEV listed</div>
                <div className="value">{String(result.kev)}</div>
              </div>
              <div>
                <div className="label">Installed version</div>
                <div className="value">{result.installed_version}</div>
              </div>
              <div>
                <div className="label">Affected range</div>
                <div className="value">{result.affected_range}</div>
              </div>
              <div>
                <div className="label">Match status</div>
                <div className="value">{result.match_status}</div>
              </div>
            </div>
            <p style={{ marginTop: 16, color: 'var(--text-hi)', fontSize: 13.5 }}>
              <strong>Reason:</strong> {result.reason}
            </p>
          </div>
        ) : (
          <div className="empty-note">{result.reason}</div>
        )
      )}
    </div>
  )
}
