const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000'

async function request(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`API error ${res.status}: ${text}`)
  }
  return res.json()
}

async function uploadFile(path, file) {
  const formData = new FormData()
  formData.append('file', file)
  const res = await fetch(`${BASE_URL}${path}`, { method: 'POST', body: formData })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error(body.detail || `Upload failed (${res.status})`)
  }
  return body
}

export const api = {
  health: () => request('/api/health'),
  dataStatus: () => request('/api/data-status'),
  profiles: () => request('/api/profiles'),
  vulnerabilities: () => request('/api/vulnerabilities'),
  vulnerability: (cve) => request(`/api/vulnerabilities/${encodeURIComponent(cve)}`),
  analyze: (profileId, topN = 5, useAi = true) =>
    request('/api/analyze', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId, top_n: topN, use_ai_explanations: useAi }),
    }),
  analyzeCustom: (profile, topN = 5, useAi = true) =>
    request('/api/analyze/custom', {
      method: 'POST',
      body: JSON.stringify({ profile, top_n: topN, use_ai_explanations: useAi }),
    }),
  compare: (profileIdA, profileIdB, topN = 5) =>
    request('/api/analyze/compare', {
      method: 'POST',
      body: JSON.stringify({ profile_id_a: profileIdA, profile_id_b: profileIdB, top_n: topN }),
    }),
  negativeTest: (profileId, cve) =>
    request('/api/negative-test', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId, cve }),
    }),
  uploadVulnerabilities: (file) => uploadFile('/api/upload/vulnerabilities', file),
  uploadProfiles: (file) => uploadFile('/api/upload/profiles', file),
  uploadGoldSet: (file) => uploadFile('/api/upload/gold-set', file),
  validateGoldSet: () => request('/api/validate/gold-set', { method: 'POST' }),
  resetToDefaults: () => request('/api/reset', { method: 'POST' }),
}
