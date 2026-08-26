import { useState } from 'react'
import { api } from '../api'
import ProfileSelector from './ProfileSelector'
import SummaryCards from './SummaryCards'
import ResultCard from './ResultCard'

export default function Dashboard({ profiles }) {
  const [selectedId, setSelectedId] = useState(profiles[0]?.id)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [useAi, setUseAi] = useState(true)

  const analyse = async () => {
    setLoading(true)
    setError(null)
    try {
      const r = await api.analyze(selectedId, 5, useAi)
      setResult(r)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div>
      <div className="hero">
        <div className="hero-eyebrow">Personalised Vulnerability Triage</div>
        <h1>From thousands of vulnerabilities to the 5 that actually matter to this organisation.</h1>
        <p className="lede">
          Select an organisation profile below. VulnSense AI matches its declared technologies
          and versions against the supplied vulnerability dataset, applies a transparent scoring
          model, and returns a ranked, evidence-backed action list — never a raw CVSS sort.
        </p>
      </div>

      <div className="section-title">Step 1 — Select organisation profile</div>
      <ProfileSelector profiles={profiles} selectedId={selectedId} onSelect={setSelectedId} />

      <div className="btn-row">
        <button className="btn btn-primary" onClick={analyse} disabled={loading || !selectedId}>
          {loading ? 'Analysing…' : 'Analyse Vulnerabilities'}
        </button>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--text-md)' }}>
          <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} />
          Use Ollama for plain-language explanations
        </label>
      </div>

      {error && <div className="error-box">{error}</div>}
      {loading && (
        <div className="loading-bar"><div className="spinner" /> Running matching → version check → scoring → ranking…</div>
      )}

      {result && (
        <>
          <SummaryCards stats={result.stats} />

          <div className="top5-header">
            <div>
              <h2>Top {result.stats.returned} Actions — {result.profile_name}</h2>
              <p>Ranked by transparent risk score · deterministic engine, AI used only for wording</p>
            </div>
          </div>

          {result.stats.shortfall_reason && (
            <div className="empty-note">{result.stats.shortfall_reason}</div>
          )}

          {result.top_results.length === 0 ? (
            <div className="empty-note">No vulnerabilities in the supplied dataset matched this organisation's declared technologies.</div>
          ) : (
            result.top_results.map((r) => <ResultCard key={r.cve} result={r} />)
          )}
        </>
      )}
    </div>
  )
}
