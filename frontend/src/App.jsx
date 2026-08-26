import { useCallback, useEffect, useState } from 'react'
import { api } from './api'
import Dashboard from './components/Dashboard'
import CompareProfiles from './components/CompareProfiles'
import NegativeTestPanel from './components/NegativeTest'
import UploadPanel from './components/UploadPanel'

const TABS = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'compare', label: 'Compare Profiles' },
  { id: 'negative-test', label: 'Negative Test' },
  { id: 'upload', label: 'Upload Data' },
]

export default function App() {
  const [tab, setTab] = useState('dashboard')
  const [profiles, setProfiles] = useState([])
  const [health, setHealth] = useState(null)
  const [loadError, setLoadError] = useState(null)
  const [dataVersion, setDataVersion] = useState(0)

  const loadProfiles = useCallback(() => {
    api.profiles().then((p) => { setProfiles(p); setLoadError(null) }).catch((e) => setLoadError(e.message))
  }, [])

  useEffect(() => {
    loadProfiles()
    api.health().then(setHealth).catch(() => setHealth({ ollama_available: false }))
  }, [loadProfiles])

  // Called by UploadPanel whenever vulnerabilities/profiles/gold-set change
  // (upload or reset). Refetches the profile list and bumps a version key so
  // Dashboard/Compare/NegativeTest remount cleanly instead of holding onto a
  // now-stale selected profile id or cached analysis result.
  const handleDataChanged = useCallback(() => {
    loadProfiles()
    setDataVersion((v) => v + 1)
  }, [loadProfiles])

  return (
    <div>
      <div className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-mark">VS</div>
            <div>
              <div className="brand-name">VulnSense AI</div>
              <div className="brand-tag">Personalised Vulnerability Triage</div>
            </div>
          </div>
          <div className="nav-tabs">
            {TABS.map((t) => (
              <button
                key={t.id}
                className={`nav-tab${tab === t.id ? ' active' : ''}`}
                onClick={() => setTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          <span className={`ollama-pill${health?.ollama_available ? ' on' : ''}`}>
            <span className="ollama-dot" />
            {health?.ollama_available ? 'Ollama connected' : 'Ollama offline — using template fallback'}
          </span>
        </div>
      </div>

      <div className="container">
        {loadError && (
          <div className="error-box" style={{ marginTop: 24 }}>
            Could not reach the backend at the configured API URL: {loadError}. Make sure
            the FastAPI server is running (see README — "uvicorn main:app --reload").
          </div>
        )}

        {!loadError && profiles.length === 0 && tab !== 'upload' && (
          <div className="loading-bar"><div className="spinner" /> Loading organisation profiles…</div>
        )}

        {tab === 'dashboard' && profiles.length > 0 && (
          <Dashboard key={`dash-${dataVersion}`} profiles={profiles} />
        )}
        {tab === 'compare' && profiles.length > 0 && (
          <CompareProfiles key={`cmp-${dataVersion}`} profiles={profiles} />
        )}
        {tab === 'negative-test' && profiles.length > 0 && (
          <NegativeTestPanel key={`neg-${dataVersion}`} profiles={profiles} />
        )}
        {tab === 'upload' && (
          <UploadPanel onDataChanged={handleDataChanged} />
        )}

        <div className="footer-note">
          VulnSense AI is a prototype. Priority thresholds and scoring weights are project-defined
          decision rules, documented in <code className="mono">backend/engine/config.py</code>, not
          industry standards. Upload your own vulnerabilities/profiles/gold-set from the "Upload
          Data" tab, or use the bundled{' '}
          <span className="synthetic-tag">synthetic/frozen sample data</span> for a quick demo.
          Uploaded data lives only in the running backend's memory — nothing is written to disk,
          and it resets whenever the backend restarts or you click "Reset to sample data."
        </div>
      </div>
    </div>
  )
}
