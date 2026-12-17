// Appels à l'agent local de l'organisation sélectionnée.
// L'agent détient les clés : le navigateur ne manipule aucun secret.

// Coordinateur et organisations de démonstration ; les organisations admises ensuite
// sont ajoutées à partir de l'annuaire du coordinateur (loadOrgs).
export const COORDINATOR = { role: "admin", name: "Coordinateur", port: 8100 };
export const ORGS = [
  COORDINATOR,
  { role: "bank", name: "Banque", port: 8101 },
  { role: "hospital", name: "Hôpital", port: 8102 },
  { role: "telecom", name: "Télécom", port: 8103 },
  { role: "cert", name: "CERT", port: 8104 },
  { role: "mallory", name: "Mallory Corp", port: 8105 },
];

/** Annuaire public du coordinateur : comptes admis, nom, identifiant opaque, agent. */
export async function directory() {
  const res = await fetch(`http://127.0.0.1:${COORDINATOR.port}/directory`);
  if (!res.ok) throw new Error(`annuaire indisponible (HTTP ${res.status})`);
  return res.json();
}

/** Liste du sélecteur : organisations connues + organisations admises ayant un agent local. */
export async function loadOrgs() {
  const known = new Set(ORGS.map((o) => o.port));
  const extra = [];
  for (const e of await directory()) {
    const port = Number(new URL(e.agentUrl || "http://x").port);
    if (port && !known.has(port)) {
      extra.push({ role: e.account, name: e.name, port });
      known.add(port);
    }
  }
  return [...ORGS, ...extra];
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.detail ? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail)) : `HTTP ${status}`);
    this.status = status;
    this.kind = body?.error;
  }
}

// Mode « une organisation » : le dashboard est lié à un seul agent (VITE_AGENT_PORT), sans
// sélecteur. Sans cette variable, mode démo : on choisit l'organisation dans une liste.
export const BOUND_PORT = Number(import.meta.env.VITE_AGENT_PORT) || null;

// Session de l'utilisateur, par agent, dans sessionStorage (effacée à la fermeture de l'onglet)
const sessionKey = (port) => `cti-session-${port}`;
export const readSession = (port) => JSON.parse(sessionStorage.getItem(sessionKey(port)) || "null");
export const saveSession = (port, s) => sessionStorage.setItem(sessionKey(port), JSON.stringify(s));
export const clearSession = (port) => sessionStorage.removeItem(sessionKey(port));

export async function login(port, loginName, password) {
  const res = await fetch(`http://127.0.0.1:${port}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login: loginName, password }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

/** Mode d'authentification d'un agent (keycloak ou local) et organisation qu'il sert. */
export async function authConfig(port) {
  const res = await fetch(`http://127.0.0.1:${port}/auth/config`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// token : chaîne (session locale) ou fonction asynchrone qui renvoie un jeton Keycloak à jour
export function agentApi(port, token, onUnauthorized) {
  const base = `http://127.0.0.1:${port}`;
  const req = async (method, path, body) => {
    const t = typeof token === "function" ? await token() : token;
    const headers = t ? { Authorization: `Bearer ${t}` } : {};
    if (body) headers["Content-Type"] = "application/json";
    const res = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && onUnauthorized) onUnauthorized();
    if (!res.ok) throw new ApiError(res.status, data);
    return data;
  };
  return {
    logout: () => req("POST", "/auth/logout"),
    me: () => req("GET", "/auth/me"),
    status: () => req("GET", "/status"),
    catalog: () => req("GET", "/intel"),
    content: (id) => req("GET", `/intel/${id}/content`),
    publish: (body) => req("POST", "/intel", body),
    vote: (id, approve, novel) => req("POST", `/intel/${id}/vote`, { approve, novel }),
    finalize: (id) => req("POST", `/intel/${id}/finalize`),
    access: (id) => req("POST", `/intel/${id}/access`),
    revoke: (id) => req("POST", `/intel/${id}/revoke`),
    exportIntel: (id, fmt) => req("GET", `/intel/${id}/export?fmt=${fmt}`),
    toMisp: (id) => req("POST", `/intel/${id}/misp`),
    feed: (feed, limit) => req("POST", "/sources/feed", { feed, limit }),
    misp: (eventId) => req("POST", "/sources/misp", { eventId }),
    organizations: () => req("GET", "/organizations"),
    membershipHistory: () => req("GET", "/organizations/history"),
    decide: (account, body) => req("PATCH", `/organizations/${account}`, body),
  };
}

// Détection du type d'un IoC saisi librement
export function guessType(v) {
  const s = v.trim();
  if (/^https?:\/\//i.test(s)) return "url";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return "ipv4";
  if (/^[a-f0-9]{64}$/i.test(s)) return "sha256";
  return "domain";
}
