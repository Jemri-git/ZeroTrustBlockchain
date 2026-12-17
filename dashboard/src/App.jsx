import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { BOUND_PORT, ORGS, agentApi, authConfig, clearSession, guessType, loadOrgs, login, readSession, saveSession } from "./api.js";
import { freshToken, keycloakFor, keycloakLogin, keycloakLogout, keycloakOrganisation } from "./auth.js";

// Permissions de l'utilisateur connecté (profil lecteur, analyste ou responsable).
// L'agent les vérifie de son côté : ici, elles servent seulement à masquer ce qui serait refusé.
const Perms = createContext(new Set());
const useCan = () => { const p = useContext(Perms); return (x) => p.has(x); };
const PROFILE_FR = { lecteur: "Lecteur", analyste: "Analyste", responsable: "Responsable" };
import { consortiumView, recentEvents } from "./chain.js";

const STATUS_LABEL = {
  PendingReview: "En relecture",
  Validated: "Validé par les pairs",
  Rejected: "Rejeté",
  Revoked: "Retiré",
};
const fmtCTI = (wei) => (Number(BigInt(wei) / 10n ** 15n) / 1000).toLocaleString("fr-FR", { maximumFractionDigits: 1 });
const fmtDate = (ts) => new Date(Number(ts) * 1000).toLocaleString("fr-FR");
const MEMBER_FR = { None: "Non inscrite", Pending: "En attente", Active: "Active", Suspended: "Suspendue", Rejected: "Refusée" };
const short = (a) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : "");

export default function App() {
  const [orgs, setOrgs] = useState(ORGS);
  const [role, setRole] = useState(BOUND_PORT ? "self" : localStorage.getItem("cti-role") || "bank");
  // objet stable : un nouvel objet à chaque rendu relancerait le rafraîchissement en boucle
  const found = BOUND_PORT ? { role: "self", name: "mon organisation", port: BOUND_PORT }
    : orgs.find((o) => o.role === role) || ORGS[1];
  const org = useMemo(() => found, [found.role, found.port, found.name]); // eslint-disable-line react-hooks/exhaustive-deps
  // Authentification : l'agent indique son mode. Keycloak → jeton du realm du consortium ;
  // local → session ouverte auprès de l'agent (identifiant / mot de passe).
  const [authCfg, setAuthCfg] = useState(null);
  const [authErr, setAuthErr] = useState(null);
  const [session, setSession] = useState(null);
  const isKc = authCfg?.mode === "keycloak";
  const orgsRef = useRef(orgs);
  orgsRef.current = orgs;
  useEffect(() => {
    let alive = true;
    setAuthCfg(null);
    setSession(null);
    setAuthErr(null);
    (async () => {
      let cfg;
      try {
        cfg = await authConfig(org.port);
      } catch (e) {
        if (alive) setAuthErr(`Agent injoignable sur le port ${org.port} : ${e.message}`);
        return;
      }
      if (!alive) return;
      setAuthCfg(cfg);
      if (cfg.mode !== "keycloak") { setSession(readSession(org.port)); return; }
      const kc = await keycloakFor(cfg);
      if (!alive || !kc.authenticated) return;
      // En mode démo, on bascule sur l'organisation du compte connecté
      const mine = keycloakOrganisation();
      if (!BOUND_PORT && mine !== cfg.organization) {
        const cfgs = await Promise.all(orgsRef.current.map((o) => authConfig(o.port).catch(() => null)));
        const target = orgsRef.current.find((o, i) => cfgs[i]?.organization === mine);
        if (alive && target) { setRole(target.role); return; }
      }
      try {
        const me = await agentApi(org.port, freshToken).me();
        if (alive) setSession(me);
      } catch (e) {
        if (alive) setAuthErr(e.message);
      }
    })();
    return () => { alive = false; };
  }, [org.port]);
  const endSession = useCallback(() => { clearSession(org.port); setSession(null); }, [org.port]);
  const signOut = async () => {
    if (isKc) return keycloakLogout();
    await api.logout().catch(() => {});
    endSession();
  };
  const api = useMemo(() => agentApi(org.port, isKc ? freshToken : session?.token, endSession),
    [org.port, isKc, session?.token, endSession]);
  const perms = useMemo(() => new Set(session?.permissions || []), [session]);
  const [tab, setTab] = useState("catalog");
  const [status, setStatus] = useState(null);
  const [catalog, setCatalog] = useState([]);
  const [error, setError] = useState(null);
  const [toast, setToast] = useState(null);

  // Organisation affichée et requête en cours : une réponse arrivée après un changement
  // d'organisation est ignorée, et on ne relance pas tant que la précédente n'est pas revenue.
  const current = useRef(role);
  const inFlight = useRef(false);
  const refresh = useCallback(async () => {
    if (inFlight.current || !session) return;
    inFlight.current = true;
    const asked = role;
    try {
      const [s, c] = await Promise.all([api.status(), api.catalog()]);
      if (current.current !== asked) return;
      setStatus(s);
      setCatalog(c);
      setError(null);
    } catch (e) {
      if (current.current === asked) setError(`Agent ${session?.organization || org.name} injoignable sur le port ${org.port} : ${e.message}`);
    } finally {
      inFlight.current = false;
    }
  }, [api, org, role, session]);

  useEffect(() => {
    localStorage.setItem("cti-role", role);
    current.current = role;
    inFlight.current = false;
    setStatus(null);
    setCatalog([]);
    refresh();
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [role, refresh]);

  // Organisations admises après le démarrage : relues dans l'annuaire du coordinateur (mode démo)
  useEffect(() => {
    if (BOUND_PORT) return undefined;
    const load = () => loadOrgs().then(setOrgs).catch(() => {});
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, []);

  const isCoordinator = !!status?.profile?.isCoordinator;
  const pendingReviews = catalog.filter((i) => i.isReviewer && i.status === "PendingReview" && i.myVote === "none").length;
  const tabs = (isCoordinator
    ? [["catalog", "Catalogue"], ["membership", "Adhésions"], ["consortium", "Consortium"]]
    : [["catalog", "Catalogue"], perms.has("publish") && ["publish", "Publier"],
      perms.has("review") && ["reviews", `Mes relectures${pendingReviews ? ` (${pendingReviews})` : ""}`],
      ["consortium", "Consortium"]]).filter(Boolean);
  useEffect(() => {
    if (status && !tabs.some(([k]) => k === tab)) setTab("catalog");
  }, [status, tab]); // eslint-disable-line react-hooks/exhaustive-deps

  const notify = (msg, kind = "ok") => {
    setToast({ msg, kind });
    setTimeout(() => setToast(null), 5000);
  };
  const run = async (fn, okMsg) => {
    try {
      const r = await fn();
      if (okMsg) notify(okMsg);
      await refresh();
      return r;
    } catch (e) {
      notify(e.message, "err");
      return null;
    }
  };

  return (
    <div className="app">
      <header>
        <div className="brand">
          <span className="logo">⛓</span>
          <div>
            <h1>CTI-Chain</h1>
            <small>Partage décentralisé de Threat Intelligence</small>
          </div>
        </div>
        <div className="header-right">
          {session && (
            <div className="user">
              <b>{session.login}</b> · {PROFILE_FR[session.profile]}
              <div className="sub">{session.organization}</div>
              <button className="ghost" onClick={signOut}>Déconnexion</button>
            </div>
          )}
          {/* avec Keycloak, l'organisation est celle du compte connecté : plus de sélecteur */}
          {!BOUND_PORT && !(isKc && session) && (
            <label className="org-select">
              Organisation (mode démo)
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                {orgs.map((o) => (
                  <option key={o.role} value={o.role}>{o.name}</option>
                ))}
              </select>
            </label>
          )}
        </div>
      </header>

      {!session ? (
        <Login port={org.port} name={authCfg?.name || org.name} cfg={authCfg} authErr={authErr}
          onLogged={(s) => { saveSession(org.port, s); setSession(s); }} />
      ) : (
      <Perms.Provider value={perms}>
      {error && <div className="banner err">{error}</div>}
      {status && <Profile status={status} />}

      <nav>
        {tabs.map(([k, label]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{label}</button>
        ))}
      </nav>

      <main>
        {tab === "catalog" && <Catalog items={catalog} api={api} run={run} />}
        {tab === "publish" && <Publish api={api} run={run} onDone={() => setTab("catalog")} />}
        {tab === "reviews" && <Reviews items={catalog.filter((i) => i.isReviewer)} api={api} run={run} />}
        {tab === "consortium" && <Consortium />}
        {tab === "membership" && isCoordinator && <Membership api={api} notify={notify} />}
      </main>
      </Perms.Provider>
      )}

      {toast && <div className={`toast ${toast.kind}`}>{toast.msg}</div>}
    </div>
  );
}

function Profile({ status }) {
  const p = status.profile;
  return (
    <section className="profile">
      <div><span className="k">Organisation</span><b>{p.name}</b><span className="mono">{short(p.address)}</span></div>
      <div><span className="k">Adhésion</span>
        <b>{p.isCoordinator ? "Coordinateur" : MEMBER_FR[p.status] || p.status}</b>
        <span>{p.isCoordinator ? "admission des membres" : Object.entries(p.roles).filter(([, v]) => v).map(([k]) => k).join(" · ")}</span></div>
      <div className="rep"><span className="k">Réputation</span><b>{(p.reputation / 100).toFixed(1)} %</b>
        <div className="bar"><i style={{ width: `${p.reputation / 100}%` }} /></div></div>
      <div><span className="k">Solde</span><b>{fmtCTI(p.balance)} CTI</b><span>{p.positive} ✓ · {p.negative} ✗</span></div>
      <div><span className="k">Réseau</span><b>bloc {status.block}</b><span>IPFS {status.ipfs ? "en ligne" : "hors ligne"}</span></div>
    </section>
  );
}

function Badge({ tlp }) {
  return <span className={`tlp tlp-${tlp.toLowerCase()}`}>TLP:{tlp}</span>;
}

function StatusBadge({ status }) {
  return <span className={`status st-${status}`}>{STATUS_LABEL[status] || status}</span>;
}

function Catalog({ items, api, run }) {
  const [open, setOpen] = useState(null);
  const can = useCan();
  if (!items.length) return <p className="empty">Aucun renseignement publié pour l'instant.</p>;
  return (
    <>
      <table>
        <thead>
          <tr><th>#</th><th>Producteur</th><th>TLP</th><th>Type</th><th>Statut</th><th>Relecture</th><th>Accès</th><th></th></tr>
        </thead>
        <tbody>
          {[...items].reverse().map((i) => (
            <tr key={i.id} className={i.mine ? "mine" : ""}>
              <td>{i.id}</td>
              <td>{i.producerName}{i.mine && <em> (vous)</em>}<div className="sub">{fmtDate(i.submittedAt)}</div></td>
              <td><Badge tlp={i.tlp} /></td>
              <td>{i.intelType}</td>
              <td><StatusBadge status={i.status} /></td>
              <td>{i.review.approvals} pour · {i.review.rejections} contre
                <div className="sub">{i.review.reviewerNames.join(", ")}</div></td>
              <td>{i.accessCount}</td>
              <td className="actions">
                {i.hasKey ? (
                  <button onClick={() => setOpen(i)}>Lire</button>
                ) : i.status === "Validated" && !i.accessGranted ? (
                  can("access") ? (
                    <button onClick={() => run(() => api.access(i.id), i.tlp === "AMBER" ? "Accès obtenu (5 CTI payés au producteur)" : "Accès obtenu")}>
                      Demander l'accès{i.tlp === "AMBER" ? " (5 CTI)" : ""}
                    </button>
                  ) : <span className="sub">accès à demander par un responsable</span>
                ) : i.accessGranted ? (
                  <span className="sub">clé en attente du producteur</span>
                ) : null}
                {i.mine && i.status !== "Revoked" && can("revoke") && (
                  <button className="ghost" onClick={() => run(() => api.revoke(i.id), "Renseignement retiré")}>Retirer</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {open && <IntelModal intel={open} api={api} run={run} onClose={() => setOpen(null)} />}
    </>
  );
}

function IntelModal({ intel, api, run, onClose }) {
  const can = useCan();
  const [content, setContent] = useState(null);
  const [err, setErr] = useState(null);
  const [exported, setExported] = useState(null);
  useEffect(() => {
    api.content(intel.id).then(setContent).catch((e) => setErr(e.message));
  }, [api, intel.id]);
  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <button className="close" onClick={onClose}>×</button>
        <h2>Renseignement #{intel.id} {content && `— ${content.title}`}</h2>
        <p><Badge tlp={intel.tlp} /> <StatusBadge status={intel.status} /> publié par <b>{intel.producerName}</b></p>
        <dl className="proof">
          <dt>CID IPFS</dt><dd className="mono">{intel.cid}</dd>
          <dt>Empreinte (paquet chiffré)</dt><dd className="mono">{intel.cipherHash}</dd>
          <dt>Intégrité</dt><dd>{content ? <span className="ok">✓ {content.integrity}</span> : err ? <span className="ko">{err}</span> : "vérification…"}</dd>
        </dl>
        {content && (
          <>
            <table className="iocs">
              <thead><tr><th>Type</th><th>Valeur</th><th>Description</th></tr></thead>
              <tbody>{content.iocs.map((i, k) => <tr key={k}><td>{i.type}</td><td className="mono">{i.value}</td><td>{i.description}</td></tr>)}</tbody>
            </table>
            <div className="row">
              {["stix", "wazuh", "txt"].map((f) => (
                <button key={f} onClick={async () => setExported(await run(() => api.exportIntel(intel.id, f)))}>Exporter {f.toUpperCase()}</button>
              ))}
              {can("misp") && <button className="ghost" onClick={() => run(() => api.toMisp(intel.id), "Importé dans MISP")}>Importer dans MISP</button>}
            </div>
            {exported && (<><p className="sub">Fichier écrit : <span className="mono">{exported.path}</span></p><pre>{exported.content.slice(0, 3000)}</pre></>)}
          </>
        )}
      </div>
    </div>
  );
}

function Publish({ api, run, onDone }) {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [tlp, setTlp] = useState("GREEN");
  const [text, setText] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [mispId, setMispId] = useState("");

  const iocs = text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const [value, ...rest] = l.split(/\s+#\s*/);
    return { type: guessType(value), value: value.trim(), description: rest.join(" ") };
  });

  const loadFeed = async (feed) => {
    const r = await run(() => api.feed(feed, 10));
    if (r) {
      setText(r.iocs.map((i) => `${i.value}  # ${i.description}`).join("\n"));
      if (!title) setTitle(feed === "feodo" ? "Serveurs C2 de botnets (Feodo Tracker)" : "URL de distribution de malwares (URLhaus)");
    }
  };
  const loadMisp = async () => {
    const r = await run(() => api.misp(mispId));
    if (r) { setText(r.iocs.map((i) => `${i.value}  # ${i.description}`).join("\n")); setTitle(r.title); }
  };
  const submit = async () => {
    setBusy(true);
    const r = await run(() => api.publish({ title, description, tlp, iocs }), "Renseignement publié et envoyé en relecture");
    setBusy(false);
    if (r) setResult(r);
  };

  return (
    <div className="publish">
      <div className="form">
        <label>Titre<input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Campagne de phishing ciblant les clients" /></label>
        <label>Description<textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} /></label>
        <label>Niveau TLP
          <select value={tlp} onChange={(e) => setTlp(e.target.value)}>
            <option value="CLEAR">CLEAR — clé publiée après validation</option>
            <option value="GREEN">GREEN — tout membre, gratuit</option>
            <option value="AMBER">AMBER — tout membre, 5 CTI reversés au producteur</option>
            <option value="RED">RED — destinataires choisis par le producteur</option>
          </select>
        </label>
        <label>Indicateurs (un par ligne, « valeur # commentaire »)
          <textarea rows={9} className="mono" value={text} onChange={(e) => setText(e.target.value)}
            placeholder={"185.220.101.4  # serveur C2\nsecure-login-bank.com  # domaine de phishing\n10.0.0.12  # IP interne : sera retirée"} />
        </label>
        <div className="row">
          <button className="ghost" onClick={() => loadFeed("feodo")}>Importer Feodo Tracker</button>
          <button className="ghost" onClick={() => loadFeed("urlhaus")}>Importer URLhaus</button>
          <input className="small" placeholder="ID événement MISP" value={mispId} onChange={(e) => setMispId(e.target.value)} />
          <button className="ghost" onClick={loadMisp} disabled={!mispId}>Importer de MISP</button>
        </div>
        <button disabled={busy || !title || !iocs.length} onClick={submit}>{busy ? "Chiffrement et publication…" : `Publier ${iocs.length} indicateur(s)`}</button>
      </div>
      <aside>
        <h3>Ce qui se passe à la publication</h3>
        <ol>
          <li>Les IP internes, domaines internes et doublons sont retirés.</li>
          <li>Les indicateurs sont convertis en bundle STIX 2.1.</li>
          <li>Le bundle est chiffré (AES-256-GCM) et déposé sur IPFS.</li>
          <li>Seuls le CID, l'empreinte du paquet chiffré et une empreinte HMAC de déduplication sont inscrits sur la chaîne.</li>
          <li>Trois relecteurs sont tirés au sort selon leur réputation et reçoivent la clé (ECIES).</li>
        </ol>
        {result && (
          <div className="result">
            <h3>Renseignement #{result.intelId} publié</h3>
            <p>Bloc {result.block} · {result.kept.length} indicateur(s) partagé(s)</p>
            {result.removed.length > 0 && (<><p><b>Retirés avant chiffrement :</b></p>
              <ul>{result.removed.map((r, k) => <li key={k}><span className="mono">{r.ioc.value}</span> — {r.reason}</li>)}</ul></>)}
            <button onClick={onDone}>Voir le catalogue</button>
          </div>
        )}
      </aside>
    </div>
  );
}

function Reviews({ items, api, run }) {
  if (!items.length) return <p className="empty">Aucune relecture ne vous a été attribuée.</p>;
  return (
    <div className="reviews">
      {[...items].reverse().map((i) => <ReviewCard key={i.id} intel={i} api={api} run={run} />)}
    </div>
  );
}

function ReviewCard({ intel, api, run }) {
  const [content, setContent] = useState(null);
  const [err, setErr] = useState(null);
  const [novel, setNovel] = useState(true);
  const pending = intel.status === "PendingReview";
  const expired = Date.now() / 1000 > Number(intel.review.deadline);
  useEffect(() => {
    let alive = true;
    setContent(null);
    setErr(null);
    if (pending) api.content(intel.id).then((c) => alive && setContent(c)).catch((e) => alive && setErr(e.message));
    return () => { alive = false; };
  }, [api, intel.id, pending]);
  return (
    <div className="card">
      <div className="card-head">
        <b>#{intel.id} {content?.title}</b> <Badge tlp={intel.tlp} /> <StatusBadge status={intel.status} />
        <span className="sub">de {intel.producerName} · échéance {fmtDate(intel.review.deadline)}</span>
      </div>
      {pending && intel.myVote === "none" && !expired && (
        <>
          {err && <p className="ko">{err}</p>}
          {content && (
            <ul className="mono">{content.iocs.map((i, k) => <li key={k}>{i.type} · {i.value} {i.description && <span className="sub">— {i.description}</span>}</li>)}</ul>
          )}
          <p className="sub">Vérifiez les indicateurs avec vos propres sources avant de voter. Votre vote engage votre réputation.</p>
          <label className="check"><input type="checkbox" checked={novel} onChange={(e) => setNovel(e.target.checked)} /> Information nouvelle pour mon organisation</label>
          <div className="row">
            <button onClick={() => run(() => api.vote(intel.id, true, novel), "Vote enregistré : approuvé")}>Approuver</button>
            <button className="danger" onClick={() => run(() => api.vote(intel.id, false, false), "Vote enregistré : rejeté")}>Rejeter</button>
          </div>
        </>
      )}
      {intel.myVote !== "none" && <p>Votre vote : <b>{intel.myVote === "approve" ? "approuvé" : "rejeté"}</b> · {intel.review.approvals} pour, {intel.review.rejections} contre</p>}
      {pending && expired && <button className="ghost" onClick={() => run(() => api.finalize(intel.id), "Relecture clôturée")}>Clôturer (échéance dépassée)</button>}
    </div>
  );
}

function Consortium() {
  const [data, setData] = useState(null);
  const [events, setEvents] = useState([]);
  const [err, setErr] = useState(null);
  useEffect(() => {
    const load = () => Promise.all([consortiumView(), recentEvents()])
      .then(([d, e]) => { setData(d); setEvents(e); setErr(null); })
      .catch((e) => setErr(e.message));
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);
  if (err) return <p className="ko">Lecture de la chaîne impossible : {err}</p>;
  if (!data) return <p>Lecture de la chaîne…</p>;
  return (
    <div className="consortium">
      <div>
        <h3>Membres (lu directement sur la chaîne, bloc {data.block})</h3>
        <table>
          <thead><tr><th>Organisation</th><th>Statut</th><th>Réputation</th><th>Publications</th><th>Bilan</th><th>Solde CTI</th></tr></thead>
          <tbody>
            {data.rows.map((r) => (
              <tr key={r.address}>
                <td>{r.name}<div className="sub mono">{short(r.address)}</div></td>
                <td>{r.status}</td>
                <td><div className="bar inline"><i style={{ width: `${r.reputation / 100}%` }} /></div> {(r.reputation / 100).toFixed(1)} %</td>
                <td>{r.submitted}</td>
                <td>{r.positive} ✓ · {r.negative} ✗</td>
                <td>{r.balance.toLocaleString("fr-FR", { maximumFractionDigits: 1 })}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div>
        <h3>Journal d'audit</h3>
        <ul className="events">
          {events.map((e, k) => <li key={k}><span className="sub">bloc {e.block}</span> {e.text}</li>)}
        </ul>
      </div>
    </div>
  );
}

const ROLE_FR = { contributor: "contributeur", reviewer: "relecteur", consumer: "consommateur" };

/** Onglet du coordinateur : vérification des dossiers et décisions d'adhésion. */
function Membership({ api, notify }) {
  const canDecide = useCan()("membership");
  const [orgs, setOrgs] = useState(null);
  const [history, setHistory] = useState([]);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);
  const load = useCallback(() => Promise.all([api.organizations(), api.membershipHistory()])
    .then(([o, h]) => { setOrgs(o); setHistory(h); setErr(null); })
    .catch((e) => setErr(e.message)), [api]);
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const decide = async (o, body, okMsg) => {
    setBusy(o.account);
    try {
      await api.decide(o.account, body);
      notify(okMsg);
      await load();
    } catch (e) {
      notify(e.message, "err");
    } finally {
      setBusy(null);
    }
  };

  if (err) return <p className="ko">Agent du coordinateur : {err}</p>;
  if (!orgs) return <p>Chargement…</p>;
  const pending = orgs.filter((o) => o.status === "Pending");
  const others = orgs.filter((o) => o.status !== "Pending");
  return (
    <div className="membership">
      <h3>Demandes en attente ({pending.length})</h3>
      {pending.length === 0 && <div className="empty">Aucune demande d'adhésion en attente.</div>}
      {!canDecide && <p className="sub">Profil en lecture seule : les décisions sont réservées à un responsable.</p>}
      {pending.map((o) => <PendingCard key={o.account} o={o} busy={busy === o.account || !canDecide} decide={decide} />)}

      <h3>Membres</h3>
      <table>
        <thead><tr><th>Organisation</th><th>Identifiant opaque</th><th>Statut</th><th>Rôles</th><th>Contact</th><th></th></tr></thead>
        <tbody>
          {others.map((o) => (
            <MemberRow key={o.account} o={o} busy={busy === o.account || !canDecide} decide={decide} />
          ))}
        </tbody>
      </table>

      <h3>Historique des décisions (événements de la chaîne)</h3>
      <table>
        <thead><tr><th>Bloc</th><th>Événement</th><th>Organisation</th><th>Justification</th></tr></thead>
        <tbody>
          {history.map((h, k) => (
            <tr key={k}>
              <td>{h.block}</td>
              <td>{h.event}{h.roles && <div className="sub">{Object.entries(h.roles).filter(([, v]) => v).map(([r]) => ROLE_FR[r]).join(", ")}</div>}</td>
              <td>{h.name || `org-${h.orgId.slice(2, 10)}`}<div className="sub mono">{short(h.account)}</div></td>
              <td>{h.justification ?? (h.justificationHash ? <span className="sub mono">{h.justificationHash.slice(0, 18)}…</span> : "")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PendingCard({ o, busy, decide }) {
  const [roles, setRoles] = useState({ contributor: true, reviewer: true, consumer: true });
  const [reason, setReason] = useState("");
  return (
    <div className="card pending">
      <div className="pending-head">
        <div>
          <b>{o.name || "Dossier non reçu"}</b>
          <div className="sub mono">compte {o.account} · org {o.orgId.slice(0, 18)}…</div>
          <div className="sub">demande inscrite le {fmtDate(o.requestedAt)}</div>
        </div>
        <span className={o.dossierVerified ? "ok" : "ko"}>
          {o.dossierVerified ? "✓ dossier signé et conforme à l'empreinte de la chaîne"
            : o.dossierReceived ? "✗ dossier non conforme à la chaîne" : "✗ dossier hors chaîne pas encore reçu"}
        </span>
      </div>
      {o.dossierVerified && (
        <dl className="proof">
          <dt>Contact</dt><dd>{o.contact}</dd>
          <dt>Agent</dt><dd className="mono">{o.agentUrl || "—"}</dd>
          <dt>Empreinte du dossier</dt><dd className="mono">{o.dossierHash}</dd>
        </dl>
      )}
      <div className="row">
        {Object.keys(ROLE_FR).map((r) => (
          <label key={r}><input type="checkbox" checked={roles[r]}
            onChange={(e) => setRoles({ ...roles, [r]: e.target.checked })} /> {ROLE_FR[r]}</label>
        ))}
        <button disabled={busy || !o.dossierVerified}
          onClick={() => decide(o, { action: "approve", justification: reason || "dossier vérifié", ...roles }, "Organisation admise")}>
          Admettre
        </button>
      </div>
      <div className="row">
        <input className="grow" placeholder="Motif (obligatoire pour un refus)" value={reason} onChange={(e) => setReason(e.target.value)} />
        <button className="danger" disabled={busy || !reason.trim()}
          onClick={() => decide(o, { action: "reject", justification: reason }, "Demande refusée")}>Refuser</button>
      </div>
    </div>
  );
}

function MemberRow({ o, busy, decide }) {
  const [reason, setReason] = useState("");
  return (
    <tr>
      <td>{o.name || "—"}<div className="sub mono">{short(o.account)}</div></td>
      <td className="mono">{o.orgId.slice(0, 18)}…</td>
      <td>{MEMBER_FR[o.status]}</td>
      <td>{Object.entries(o.roles).filter(([, v]) => v).map(([r]) => ROLE_FR[r]).join(", ")}</td>
      <td>{o.contact || "—"}</td>
      <td className="actions">
        {(o.status === "Active" || o.status === "Suspended") && (
          <>
            <input className="small" placeholder="Motif" value={reason} onChange={(e) => setReason(e.target.value)} />
            {o.status === "Active" ? (
              <button className="danger" disabled={busy || !reason.trim()}
                onClick={() => decide(o, { action: "suspend", justification: reason }, "Membre suspendu")}>Suspendre</button>
            ) : (
              <button disabled={busy}
                onClick={() => decide(o, { action: "reactivate", justification: reason }, "Membre réactivé")}>Réactiver</button>
            )}
          </>
        )}
      </td>
    </tr>
  );
}

function Login({ port, name, cfg, authErr, onLogged }) {
  const [loginName, setLoginName] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      onLogged(await login(port, loginName, password));
    } catch (x) {
      setErr(x.status ? x.message : `agent injoignable sur le port ${port}`);
    } finally {
      setBusy(false);
      setPassword("");
    }
  };
  if (!cfg) {
    return <div className="login card"><h2>Connexion</h2>{authErr ? <p className="ko">{authErr}</p> : <p className="sub">Contact de l'agent…</p>}</div>;
  }
  if (cfg.mode === "keycloak") {
    return (
      <div className="login card">
        <h2>Connexion</h2>
        <p className="sub">Agent de {name} · http://127.0.0.1:{port}</p>
        <p>L'identité des utilisateurs est gérée par le Keycloak du consortium ({cfg.keycloakUrl}).</p>
        {authErr && <p className="ko">{authErr}</p>}
        {authErr ? <button className="ghost" onClick={keycloakLogout}>Changer de compte</button>
          : <button onClick={keycloakLogin}>Se connecter avec Keycloak</button>}
      </div>
    );
  }
  return (
    <form className="login card" onSubmit={submit}>
      <h2>Connexion</h2>
      <p className="sub">Agent de {name} · http://127.0.0.1:{port}</p>
      <label>Identifiant<input autoComplete="username" value={loginName} onChange={(e) => setLoginName(e.target.value)} /></label>
      <label>Mot de passe<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {err && <p className="ko">{err}</p>}
      <button disabled={busy || !loginName || !password}>{busy ? "Connexion…" : "Se connecter"}</button>
    </form>
  );
}
