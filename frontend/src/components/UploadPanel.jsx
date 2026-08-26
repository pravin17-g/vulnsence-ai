import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'

function Dropzone({ label, hint, accept, onFile, disabled }) {
  const [dragging, setDragging] = useState(false)

  const handleFiles = useCallback((files) => {
    if (files && files[0]) onFile(files[0])
  }, [onFile])

  return (
    <div
      className={`dropzone${dragging ? ' dragging' : ''}`}
      onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => { e.preventDefault(); setDragging(false); handleFiles(e.dataTransfer.files) }}
      onClick={() => !disabled && document.getElementById(`file-${label}`).click()}
    >
      <input
        id={`file-${label}`}
        type="file"
        accept={accept}
        disabled={disabled}
        onChange={(e) => handleFiles(e.target.files)}
      />
      <div className="dz-label">Click or drag a file here</div>
      <div className="dz-hint">{hint}</div>
    </div>
  )
}

function SourceTag({ source }) {
  if (!source) return null
  if (source.origin === 'uploaded') {
    return <span className="upload-source-tag uploaded">✓ Your file: {source.filename} ({source.count} rows)</span>
  }
  if (source.origin === 'default') {
    return <span className="upload-source-tag default">Sample data ({source.count} rows)</span>
  }
  return <span className="upload-source-tag none">Not loaded</span>
}

export default function UploadPanel({ onDataChanged }) {
  const [status, setStatus] = useState(null)
  const [feedback, setFeedback] = useState({})
  const [busy, setBusy] = useState({})
  const [goldResult, setGoldResult] = useState(null)
  const [goldError, setGoldError] = useState(null)
  const [goldLoading, setGoldLoading] = useState(false)

  const refreshStatus = useCallback(async () => {
    try {
      const s = await api.dataStatus()
      setStatus(s)
    } catch (e) {
      // status endpoint might not be reachable yet — leave status null, panel still usable
    }
  }, [])

  useEffect(() => { refreshStatus() }, [refreshStatus])

  const doUpload = async (key, uploadFn, file) => {
    setBusy((b) => ({ ...b, [key]: true }))
    setFeedback((f) => ({ ...f, [key]: null }))
    try {
      const result = await uploadFn(file)
      setFeedback((f) => ({ ...f, [key]: { ok: true, message: result.message } }))
      await refreshStatus()
      onDataChanged?.()
    } catch (e) {
      setFeedback((f) => ({ ...f, [key]: { ok: false, message: e.message } }))
    } finally {
      setBusy((b) => ({ ...b, [key]: false }))
    }
  }

  const runGoldSet = async () => {
    setGoldLoading(true)
    setGoldError(null)
    try {
      const r = await api.validateGoldSet()
      setGoldResult(r)
    } catch (e) {
      setGoldError(e.message)
    } finally {
      setGoldLoading(false)
    }
  }

  const reset = async () => {
    setBusy((b) => ({ ...b, reset: true }))
    try {
      await api.resetToDefaults()
      setFeedback({})
      setGoldResult(null)
      await refreshStatus()
      onDataChanged?.()
    } finally {
      setBusy((b) => ({ ...b, reset: false }))
    }
  }

  return (
    <div>
      <div className="hero" style={{ paddingTop: 40, paddingBottom: 8 }}>
        <div className="hero-eyebrow">Bring your own data</div>
        <h1 style={{ fontSize: 30 }}>Upload your vulnerabilities, profiles, and gold set</h1>
        <p className="lede">
          Replace the bundled sample dataset with your own. Uploaded files go through the same
          flexible column-mapping and validation as the sample data — nothing on disk is ever
          modified, and everything can be reset back to the sample data at any time.
        </p>
      </div>

      <div className="upload-grid">
        <div className="upload-card">
          <div className="upload-card-title">Vulnerabilities CSV</div>
          <p className="upload-card-desc">
            Needs a CVE identifier, vendor, and product column at minimum (common header names
            are auto-detected). Optional columns: affected versions, CVSS, KEV, EPSS,
            description, reference URL, published/updated dates.
          </p>
          <SourceTag source={status?.vulnerabilities} />
          <Dropzone
            label="vulns"
            hint=".csv up to 5MB"
            accept=".csv"
            disabled={busy.vulns}
            onFile={(file) => doUpload('vulns', api.uploadVulnerabilities, file)}
          />
          {feedback.vulns && (
            <div className={`upload-feedback ${feedback.vulns.ok ? 'success' : 'error'}`}>
              {feedback.vulns.message}
            </div>
          )}
        </div>

        <div className="upload-card">
          <div className="upload-card-title">Organisation Profiles JSON</div>
          <p className="upload-card-desc">
            A JSON list of profile objects (or a single object), each needing name, exposure
            (internet-facing / internal / mixed), technologies (vendor + product [+ version]),
            and services (name + importance).
          </p>
          <SourceTag source={status?.profiles} />
          <Dropzone
            label="profiles"
            hint=".json up to 5MB"
            accept=".json"
            disabled={busy.profiles}
            onFile={(file) => doUpload('profiles', api.uploadProfiles, file)}
          />
          {feedback.profiles && (
            <div className={`upload-feedback ${feedback.profiles.ok ? 'success' : 'error'}`}>
              {feedback.profiles.message}
            </div>
          )}
        </div>

        <div className="upload-card">
          <div className="upload-card-title">Gold Set CSV (optional)</div>
          <p className="upload-card-desc">
            Known-correct expected match statuses (profile_id, cve, expected_match_status) used
            to validate the engine's matching logic against your data — not used for ranking.
          </p>
          <SourceTag source={status?.gold_set} />
          <Dropzone
            label="goldset"
            hint=".csv up to 5MB"
            accept=".csv"
            disabled={busy.goldset}
            onFile={(file) => doUpload('goldset', api.uploadGoldSet, file)}
          />
          {feedback.goldset && (
            <div className={`upload-feedback ${feedback.goldset.ok ? 'success' : 'error'}`}>
              {feedback.goldset.message}
            </div>
          )}
        </div>
      </div>

      <div className="btn-row" style={{ marginTop: 20 }}>
        <button className="btn" onClick={reset} disabled={busy.reset}>
          {busy.reset ? 'Resetting…' : 'Reset to sample data'}
        </button>
        <button className="btn btn-primary" onClick={runGoldSet} disabled={goldLoading}>
          {goldLoading ? 'Validating…' : 'Run Gold Set Validation'}
        </button>
      </div>

      {goldError && <div className="error-box">{goldError}</div>}

      {goldResult && (
        <div className="panel panel-pad" style={{ marginTop: 20 }}>
          <div className="section-title">Gold set validation result</div>
          <div className="goldset-summary">
            <div className="goldset-summary-item"><div className="n" style={{ color: 'var(--text-hi)' }}>{goldResult.total}</div><div className="l">Total rows</div></div>
            <div className="goldset-summary-item"><div className="n" style={{ color: 'var(--low)' }}>{goldResult.passed}</div><div className="l">Passed</div></div>
            <div className="goldset-summary-item"><div className="n" style={{ color: 'var(--urgent)' }}>{goldResult.failed}</div><div className="l">Failed</div></div>
            <div className="goldset-summary-item"><div className="n" style={{ color: 'var(--text-lo)' }}>{goldResult.skipped}</div><div className="l">Skipped</div></div>
          </div>

          <div style={{ border: '1px solid var(--line)', borderRadius: 10, overflow: 'hidden' }}>
            <div className="goldset-row header">
              <span>Profile</span><span>CVE</span><span>Expected</span><span>Actual</span><span>Result</span>
            </div>
            {goldResult.rows.map((r, i) => (
              <div className="goldset-row" key={i}>
                <span>{r.profile_id}</span>
                <span>{r.cve}</span>
                <span>{r.expected_match_status}</span>
                <span>{r.actual_match_status || '—'}</span>
                <span className={`goldset-verdict ${r.result}`}>{r.result}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
