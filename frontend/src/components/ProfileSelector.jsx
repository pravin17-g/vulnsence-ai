export default function ProfileSelector({ profiles, selectedId, onSelect }) {
  return (
    <div className="profile-grid">
      {profiles.map((p) => (
        <button
          key={p.id}
          className={`profile-card${selectedId === p.id ? ' selected' : ''}`}
          onClick={() => onSelect(p.id)}
        >
          <div className="profile-card-name">{p.name}</div>
          <div className="profile-card-type">{p.type || 'Organisation'}</div>
          <span className={`exposure-badge exposure-${p.exposure}`}>{p.exposure}</span>
          <div className="profile-chip-row" style={{ marginTop: 12 }}>
            {p.technologies.slice(0, 4).map((t, i) => (
              <span className="chip" key={i}>{t.product}</span>
            ))}
          </div>
          <div className="profile-chip-row">
            {p.services.map((s, i) => (
              <span className="chip" key={i}>{s.name} · {s.importance}</span>
            ))}
          </div>
        </button>
      ))}
    </div>
  )
}
