/** Identité visuelle : logo et page d'accueil (connexion, inscription). */
export function Logo({ size = 36 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="8" fill="var(--navy)" />
      <g fill="none" strokeWidth="2.4">
        <rect x="6" y="11" width="12" height="10" rx="5" stroke="#fff" />
        <rect x="14" y="11" width="12" height="10" rx="5" stroke="#5eead4" />
      </g>
    </svg>
  );
}

// Membres du consortium, reliés entre eux sans serveur central
const NODES = [[250, 60], [420, 150], [430, 335], [265, 440], [85, 350], [75, 155]];
const LINKS = NODES.flatMap((a, i) => NODES.slice(i + 1).map((b) => [a, b]));

function Network() {
  return (
    <svg className="network" viewBox="0 0 500 500" aria-hidden="true">
      {LINKS.map(([a, b], k) => <line key={k} x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} />)}
      {NODES.map(([x, y], k) => (
        <g key={k} transform={`translate(${x} ${y})`}>
          <circle className="halo" r="36" />
          <circle className="node" r="25" />
          <path className="shield" d="M0-11 9-7.5V0C9 6 5 9.5 0 12-5 9.5-9 6-9 0V-7.5Z" />
        </g>
      ))}
    </svg>
  );
}

/** Mise en page de l'accueil : identité à gauche, formulaire à droite. */
export function Gate({ children }) {
  return (
    <div className="gate">
      <div className="gate-brand">
        <div className="brand"><Logo size={44} /><b>CTI-Chain</b></div>
        <Network />
        <p>Partage décentralisé de Threat Intelligence</p>
      </div>
      <main className="gate-form">{children}</main>
    </div>
  );
}
