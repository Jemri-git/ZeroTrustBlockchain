// Appels à l'agent local de l'organisation du compte connecté.
// L'agent détient les clés : le navigateur ne manipule aucun secret.

const COORDINATOR_PORT = 8100;
// Agents du coordinateur et des organisations de démonstration ; ceux des organisations
// inscrites ensuite sont lus dans l'annuaire et auprès du service d'inscription.
const KNOWN_PORTS = [COORDINATOR_PORT, 8101, 8102, 8103, 8104, 8105];

/** Annuaire public du coordinateur : comptes admis, nom, identifiant opaque, agent. */
export async function directory(port = COORDINATOR_PORT) {
  const res = await fetch(`http://127.0.0.1:${port}/directory`);
  if (!res.ok) throw new Error(`annuaire indisponible (HTTP ${res.status})`);
  return res.json();
}

// Service d'inscription : formulaire « Rejoindre le consortium »
const WELCOME = "http://127.0.0.1:8099";

/** Dépose une demande d'adhésion : compte, demande sur la chaîne, dossier au coordinateur. */
export async function joinConsortium(body) {
  let res;
  try {
    res = await fetch(`${WELCOME}/join`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    throw new Error("service d'inscription injoignable : relancez les agents avec « serve-all »");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "certains champs sont invalides");
  return data;
}

/** Configuration d'authentification du consortium, lue auprès du premier agent qui répond. */
export async function consortiumAuth() {
  for (const port of KNOWN_PORTS) {
    const cfg = await authConfig(port).catch(() => null);
    if (cfg) return cfg;
  }
  throw new Error("aucun agent ne répond : lancez les agents avec « serve-all »");
}

/** Port de l'agent de l'organisation indiquée par le compte connecté, même si elle attend son admission. */
export async function findAgent(organization) {
  const serves = async (port) => {
    if ((await authConfig(port)).organization !== organization) throw new Error("autre organisation");
    return port;
  };
  const known = await Promise.any(KNOWN_PORTS.map(serves)).catch(() => null);
  if (known) return known;
  const listed = (await directory().catch(() => [])).map((e) => Number(new URL(e.agentUrl || "http://x").port));
  const joined = (await fetch(`${WELCOME}/agents`).then((r) => r.json()).catch(() => [])).map((a) => a.port);
  return Promise.any([...new Set([...listed, ...joined])].filter(Boolean).map(serves)).catch(() => null);
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.detail ? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail)) : `HTTP ${status}`);
    this.status = status;
    this.kind = body?.error;
  }
}

// Dashboard lié à un seul agent (VITE_AGENT_PORT). Sans cette variable, l'agent est celui de
// l'organisation du compte Keycloak connecté.
export let BOUND_PORT = Number(import.meta.env.VITE_AGENT_PORT) || null;

/** Consortium sur une autre machine : le dashboard se lie à l'agent de l'organisation de cette machine. */
export async function detectOwnAgent() {
  if (BOUND_PORT) return { remote: false };
  const mode = await fetch(`${WELCOME}/mode`).then((r) => r.json()).catch(() => ({ remote: false }));
  if (mode.port) BOUND_PORT = mode.port;
  return mode;
}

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
    node: () => req("GET", "/node"),
    associateNode: (body) => req("POST", "/node", body),
    nodeHosts: () => req("GET", "/node/hosts"),
    askHost: (account) => req("POST", "/node/host", { account }),
    answerGuest: (account, accept) => req("POST", `/hosting/${account}`, { accept }),
    nodeKit: async () => {
      const t = typeof token === "function" ? await token() : token;
      const res = await fetch(`${base}/node/kit`, { headers: { Authorization: `Bearer ${t}` } });
      if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => ({})));
      return res.blob();
    },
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
    openVotes: () => req("GET", "/membership/votes"),
    voteOnMember: (account, support) => req("POST", `/membership/votes/${account}`, { support }),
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
