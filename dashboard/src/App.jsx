import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { BOUND_PORT, agentApi, authConfig, clearSession, consortiumAuth, detectOwnAgent, findAgent, guessType, joinConsortium, login, readSession, saveSession } from "./api.js";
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
  Inconclusive: "Non concluant",
};
const fmtCTI = (wei) => (Number(BigInt(wei) / 10n ** 15n) / 1000).toLocaleString("fr-FR", { maximumFractionDigits: 1 });
const fmtDate = (ts) => new Date(Number(ts) * 1000).toLocaleString("fr-FR");
const MEMBER_FR = { None: "Non inscrite", Pending: "En attente", Active: "Active", Suspended: "Suspendue", Rejected: "Refusée", Voting: "Vote en cours" };
const short = (a) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : "");

export default function App() {
  // Agent de l'organisation : inconnu tant que l'utilisateur n'est pas connecté
  const [port, setPort] = useState(BOUND_PORT);
  // Authentification : l'agent indique son mode. Keycloak → jeton du realm du consortium ;
  // local → session ouverte auprès de l'agent (identifiant / mot de passe).
  const [authCfg, setAuthCfg] = useState(null);
  const [authErr, setAuthErr] = useState(null);
  const [opening, setOpening] = useState(false);
  const [session, setSession] = useState(null);
  const [joining, setJoining] = useState(false);
  const isKc = authCfg?.mode === "keycloak";
  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const own = await detectOwnAgent();
        if (!alive) return;
        if (own.remote && !own.port) { setAuthCfg({ mode: "new" }); return; }
        if (own.port) setPort(own.port);
        const cfg = await (BOUND_PORT ? authConfig(BOUND_PORT) : consortiumAuth());
        if (!alive) return;
        setAuthCfg(cfg);
        if (cfg.mode !== "keycloak") { if (BOUND_PORT) setSession(readSession(BOUND_PORT)); return; }
        const kc = await keycloakFor(cfg);
        if (!alive || !kc.authenticated) return;
        setOpening(true);
        // L'organisation vient du jeton Keycloak, jamais d'un choix de l'utilisateur
        const mine = keycloakOrganisation();
        const agentPort = BOUND_PORT || (mine && await findAgent(mine));
        if (!agentPort) {
          throw new Error(mine ? `l'agent de votre organisation (${mine}) ne répond pas : vérifiez qu'il est lancé`
            : "ce compte n'est rattaché à aucune organisation");
        }
        const me = await agentApi(agentPort, freshToken).me();
        if (alive) { setPort(agentPort); setSession(me); }
      } catch (e) {
        if (alive) setAuthErr(e.message);
      } finally {
        if (alive) setOpening(false);
      }
    })();
    return () => { alive = false; };
  }, []);
  const endSession = useCallback(() => { clearSession(port); setSession(null); }, [port]);
  const signOut = async () => {
    if (isKc) return keycloakLogout();
    await api.logout().catch(() => {});
    endSession();
  };
  const api = useMemo(() => agentApi(port, isKc ? freshToken : session?.token, endSession),
    [port, isKc, session?.token, endSession]);
  const perms = useMemo(() => new Set(session?.permissions || []), [session]);
  const [tab, setTab] = useState("catalog");
  const [status, setStatus] = useState(null);
  const [catalog, setCatalog] = useState([]);
  const [error, setError] = useState(null);
  const [nodeDown, setNodeDown] = useState(false);
  const [toast, setToast] = useState(null);

  // Une réponse arrivée après un changement de session est ignorée, et on ne relance pas
  // tant que la précédente n'est pas revenue.
  const current = useRef(null);
  const inFlight = useRef(false);
  const refresh = useCallback(async () => {
    if (inFlight.current || !session) return;
    inFlight.current = true;
    try {
      const [s, c] = await Promise.all([api.status(), api.catalog()]);
      if (current.current !== api) return;
      setStatus(s);
      setCatalog(c);
      setError(null);
      setNodeDown(false);
    } catch (e) {
      if (current.current !== api) return;
      setError(e.kind === "node-down" ? `${e.message}. Voir l'onglet « Mon nœud ».` : `Agent ${session.organization} injoignable sur le port ${port} : ${e.message}`);
      if (e.kind === "node-down") setNodeDown(true);
    } finally {
      if (current.current === api) inFlight.current = false;
    }
  }, [api, port, session]);

  useEffect(() => {
    current.current = api;
    inFlight.current = false;
    setStatus(null);
    setCatalog([]);
    refresh();
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [api, refresh]);

  const isCoordinator = !!status?.profile?.isCoordinator;
  const pendingReviews = catalog.filter((i) => i.isReviewer && i.status === "PendingReview" && i.myVote === "none").length;
  const isActive = status?.profile?.status === "Active";
  // Votes d'adhésion en attente de cette organisation
  const [memberVotes, setMemberVotes] = useState([]);
  const loadVotes = useCallback(() => api.openVotes().then(setMemberVotes).catch(() => {}), [api]);
  useEffect(() => {
    setMemberVotes([]);
    if (!isActive) return undefined;
    loadVotes();
    const t = setInterval(loadVotes, 6000);
    return () => clearInterval(t);
  }, [isActive, loadVotes]);
  const pendingVotes = memberVotes.filter((v) => v.canVote && v.myVote === null).length;
  const tabs = (isCoordinator
    ? [["catalog", "Catalogue"], ["membership", "Adhésions"], ["consortium", "Consortium"]]
    : [["catalog", "Catalogue"], isActive && perms.has("publish") && ["publish", "Publier"],
      isActive && perms.has("review") && ["reviews", `Mes relectures${pendingReviews ? ` (${pendingReviews})` : ""}`],
      isActive && ["votes", `Adhésions${pendingVotes ? ` (${pendingVotes})` : ""}`],
      ["consortium", "Consortium"],
      (isActive || nodeDown) && ["node", `Mon nœud${status?.node?.requests ? ` (${status.node.requests})` : ""}`]]).filter(Boolean);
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
        </div>
      </header>

      {!session && joining ? (
        <Join keycloak={isKc} onClose={() => (authCfg?.mode === "new" ? window.location.reload() : setJoining(false))} />
      ) : !session ? (
        <Login onJoin={BOUND_PORT ? null : () => setJoining(true)} cfg={authCfg} authErr={authErr} opening={opening}
          onLogged={(s) => { saveSession(port, s); setSession(s); }} />
      ) : (
      <Perms.Provider value={perms}>
      {error && <div className="banner err">{error}</div>}
      {status && <Profile status={status} />}
      {status?.profile?.status === "Pending" && (
        <div className="banner info">Votre demande d'adhésion est en attente. Le coordinateur vérifie votre dossier, puis les membres votent. Vous pourrez ensuite publier, relire ou consulter des renseignements.</div>
      )}
      {status?.profile?.status === "Voting" && status.profile.ballot && (
        <div className="banner info">Le coordinateur a donné un avis favorable. Les membres votent : <VoteCount b={status.profile.ballot} />, jusqu'au {fmtDate(status.profile.ballot.deadline)}.</div>
      )}
      {isActive && !isCoordinator && status.node && !status.node.mode && tab !== "node" && (
        <div className="banner info">Votre organisation est admise. Pour publier et demander des accès, associez d'abord un nœud. <button className="ghost" onClick={() => setTab("node")}>Ouvrir « Mon nœud »</button></div>
      )}
      {status?.profile?.status === "Suspended" && (
        <div className="banner err">Votre organisation est suspendue par le coordinateur.{status.profile.ballot && <> Les autres membres votent pour confirmer ou lever cette suspension, jusqu'au {fmtDate(status.profile.ballot.deadline)}.</>}</div>
      )}
      {status?.profile?.status === "Rejected" && !isCoordinator && (
        <div className="banner err">Votre demande d'adhésion a été refusée.</div>
      )}

      <nav>
        {tabs.map(([k, label]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{label}</button>
        ))}
      </nav>

      <main>
        {tab === "catalog" && <Catalog items={catalog} api={api} run={run} hasMisp={!!status?.misp} />}
        {tab === "publish" && <Publish api={api} run={run} hasMisp={!!status?.misp} onDone={() => setTab("catalog")} />}
        {tab === "reviews" && <Reviews items={catalog.filter((i) => i.isReviewer)} api={api} run={run} />}
        {tab === "consortium" && <Consortium port={port} />}
        {tab === "node" && <MyNode api={api} notify={notify} refresh={refresh} />}
        {tab === "votes" && isActive && <MemberVotes votes={memberVotes} reload={loadVotes} api={api} notify={notify} />}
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

function Catalog({ items, api, run, hasMisp }) {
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
      {open && <IntelModal intel={open} api={api} run={run} hasMisp={hasMisp} onClose={() => setOpen(null)} />}
    </>
  );
}

function IntelModal({ intel, api, run, hasMisp, onClose }) {
  const can = useCan();
  const [content, setContent] = useState(null);
  const [err, setErr] = useState(null);
  const [exported, setExported] = useState(null);
  const [mispMsg, setMispMsg] = useState("");
  const toMisp = async () => {
    const r = await run(() => api.toMisp(intel.id));
    if (r) setMispMsg(r.created ? `Événement MISP n° ${r.mispEventId} créé` : `Déjà dans MISP : événement n° ${r.mispEventId}`);
  };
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
              {can("misp") && hasMisp && <button className="ghost" onClick={toMisp}>Importer dans MISP</button>}
              {mispMsg && <span className="ok">{mispMsg}</span>}
            </div>
            {exported && (<><p className="sub">Fichier écrit : <span className="mono">{exported.path}</span></p><pre>{exported.content.slice(0, 3000)}</pre></>)}
          </>
        )}
      </div>
    </div>
  );
}

function Publish({ api, run, hasMisp, onDone }) {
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
    if (r) { setText(r.iocs.map((i) => `${i.value}  # ${i.description}`).join("\n")); setTitle(r.title); if (r.tlp) setTlp(r.tlp); }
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
          {hasMisp && (<>
            <input className="small" placeholder="ID événement MISP" value={mispId} onChange={(e) => setMispId(e.target.value)} />
            <button className="ghost" onClick={loadMisp} disabled={!mispId}>Importer de MISP</button>
          </>)}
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

function Consortium({ port }) {
  const [data, setData] = useState(null);
  const [events, setEvents] = useState([]);
  const [err, setErr] = useState(null);
  useEffect(() => {
    const load = () => Promise.all([consortiumView(port), recentEvents(port)])
      .then(([d, e]) => { setData(d); setEvents(e); setErr(null); })
      .catch((e) => setErr(e.message));
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [port]);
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

function VoteCount({ b }) {
  return <><b>{b.approvals} pour</b> sur {b.required} nécessaires, {b.rejections} contre ({b.eligible} votants)</>;
}

/** Onglet des membres : votes sur les admissions et les suspensions. */
/** Nœuds de l'organisation : les siens (kit, association) ou ceux d'un membre qui l'héberge. */
function MyNode({ api, notify, refresh }) {
  const canManage = useCan()("node");
  const [n, setN] = useState(null);
  const [err, setErr] = useState(null);
  const [choice, setChoice] = useState(null);
  const load = useCallback(() => api.node().then((r) => { setN(r); setErr(null); }).catch((e) => setErr(e.message)), [api]);
  useEffect(() => {
    load();
    const t = setInterval(load, 6000);
    return () => clearInterval(t);
  }, [load]);
  if (!n) return err ? <p className="ko">{err}</p> : <p>Chargement…</p>;
  const done = () => { setChoice(null); load(); refresh(); };
  const requests = n.guests.filter((g) => g.status === "pending");
  const guests = n.guests.filter((g) => g.status === "accepted");
  const answer = async (g, accept) => {
    try {
      await api.answerGuest(g.account, accept);
      notify(accept ? `${g.name || "L'organisation"} peut utiliser vos nœuds` : "Demande refusée");
      load();
    } catch (e) { notify(e.message, "err"); }
  };
  return (
    <div className="membership">
      <h3>Nœuds utilisés par votre organisation</h3>
      {n.mode ? (
        <div className="card">
          <b>{n.mode === "own" ? "Nœuds propres à votre organisation" : `Nœuds de ${n.host}, qui héberge votre organisation`}</b>
          <dl className="proof">
            <dt>Nœud Besu</dt>
            <dd>{n.besu ? <span className="ok">✓ en ligne</span> : <span className="ko">✗ ne répond pas</span>} <span className="mono">{n.rpcUrl}</span>
              {n.besu && ` · bloc ${n.block} · ${n.peers} nœud(s) relié(s)`}{n.validator === false && " · non validateur"}{n.validator && " · validateur"}</dd>
            <dt>Nœud IPFS</dt>
            <dd>{n.ipfs ? <span className="ok">✓ en ligne</span> : <span className="ko">✗ ne répond pas</span>} <span className="mono">{n.ipfsUrl}</span></dd>
            {n.since && <><dt>Associés le</dt><dd>{fmtDate(n.since)}</dd></>}
          </dl>
        </div>
      ) : (
        <p>Aucun nœud associé : votre organisation ne peut pas encore publier ni demander d'accès. Choisissez l'une des deux solutions.</p>
      )}
      {n.pending && (
        <div className={`banner ${n.pending.status === "refused" ? "err" : "info"}`}>
          {n.pending.status === "refused" ? `${n.pending.name} a refusé de vous héberger. Choisissez un autre membre ou vos propres nœuds.`
            : `Demande d'hébergement envoyée à ${n.pending.name}. Vos accès s'ouvriront dès son accord.`}
        </div>
      )}
      {!canManage && !n.mode && <p className="sub">Ce choix engage l'organisation : il est réservé à un responsable.</p>}
      {canManage && n.suggested && n.configurable && (
        <>
          <div className="row">
            <button className={choice === "own" ? "" : "ghost"} onClick={() => setChoice("own")}>{n.mode === "own" ? "Changer de nœuds" : n.mode ? "Passer à mes propres nœuds" : "Mes propres nœuds"}</button>
            {!n.remote && <button className={choice === "host" ? "" : "ghost"} onClick={() => setChoice("host")}>{n.mode ? "Être hébergé par un membre" : "Nœud d'un membre"}</button>}
          </div>
          {choice === "own" && <OwnNode api={api} suggested={n.suggested} notify={notify} done={() => { load(); refresh(); }} />}
          {choice === "host" && <HostChoice api={api} notify={notify} done={done} />}
        </>
      )}
      {n.canHost && !n.remote && (
        <>
          <h3>Organisations hébergées ({guests.length})</h3>
          {requests.map((g) => (
            <div className="card pending" key={g.account}>
              <b>{g.name || short(g.account)} demande à utiliser vos nœuds</b>
              <p className="sub">Ses transactions et ses fichiers chiffrés passeront par vos machines. Ses fichiers restent chiffrés et vous ne pourrez pas signer à sa place.</p>
              {canManage ? (
                <div className="row">
                  <button onClick={() => answer(g, true)}>Accepter</button>
                  <button className="danger" onClick={() => answer(g, false)}>Refuser</button>
                </div>
              ) : <p className="sub">Réponse réservée à un responsable.</p>}
            </div>
          ))}
          {guests.length > 0 ? <div className="card"><ul>{guests.map((g) => <li key={g.account}>{g.name || short(g.account)}</li>)}</ul></div>
            : !requests.length && <div className="empty">Aucune organisation n'utilise vos nœuds.</div>}
        </>
      )}
    </div>
  );
}

function OwnNode({ api, suggested, notify, done }) {
  const [f, setF] = useState(suggested);
  const [busy, setBusy] = useState(false);
  const [checks, setChecks] = useState([]);
  const download = async () => {
    try {
      const url = URL.createObjectURL(await api.nodeKit());
      const a = Object.assign(document.createElement("a"), { href: url, download: "cti-kit-connexion.zip" });
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e) { notify(e.message, "err"); }
  };
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await api.associateNode(f);
      setChecks(r.checks);
      if (r.associated) { notify("Nœuds vérifiés et associés : votre agent les utilise maintenant"); done(); }
    } catch (x) { notify(x.message, "err"); } finally { setBusy(false); }
  };
  return (
    <form className="form" onSubmit={submit}>
      <div><b>1. Installer les nœuds</b>
        <p className="sub">Si vos nœuds ne sont pas encore reliés au consortium, téléchargez le kit, décompressez-le, puis lancez <code>docker compose up -d</code> dans son dossier. Il contient une clé secrète du réseau : ne le diffusez pas.</p>
        <button type="button" className="ghost" onClick={download}>Télécharger le kit de connexion</button></div>
      <b>2. Associer les nœuds</b>
      <label>Adresse du nœud Besu (RPC)
        <input required type="url" value={f.rpcUrl} onChange={(e) => setF({ ...f, rpcUrl: e.target.value })} /></label>
      <label>Adresse du nœud IPFS (API)
        <input required type="url" value={f.ipfsUrl} onChange={(e) => setF({ ...f, ipfsUrl: e.target.value })} /></label>
      <div><button disabled={busy}>{busy ? "Vérification…" : "Vérifier et associer"}</button></div>
      {checks.length > 0 && (
        <ul className="checks">{checks.map((c) => (
          <li key={c.label} className={c.ok ? "ok" : "ko"}>{c.ok ? "✓" : "✗"} {c.label}<span className="sub"> : {c.detail}</span></li>
        ))}</ul>
      )}
    </form>
  );
}

function HostChoice({ api, notify, done }) {
  const [hosts, setHosts] = useState(null);
  const [account, setAccount] = useState("");
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { api.nodeHosts().then(setHosts).catch((e) => setErr(e.message)); }, [api]);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.askHost(account);
      notify("Demande d'hébergement envoyée");
      done();
    } catch (x) { notify(x.message, "err"); setBusy(false); }
  };
  if (err) return <p className="ko">{err}</p>;
  if (!hosts) return <p>Chargement…</p>;
  return (
    <form className="form" onSubmit={submit}>
      <p className="sub">Rien à installer, mais vous dépendrez de ce membre : si ses nœuds s'arrêtent, vous serez coupés du réseau. Il pourra voir votre activité, pas lire vos contenus chiffrés.</p>
      <label>Membre hébergeur
        <select required value={account} onChange={(e) => setAccount(e.target.value)}>
          <option value="">Choisir…</option>
          {hosts.map((h) => <option key={h.account} value={h.account}>{h.name}</option>)}
        </select></label>
      <div><button disabled={busy || !account}>{busy ? "Envoi…" : "Demander l'hébergement"}</button></div>
    </form>
  );
}

function MemberVotes({ votes, reload, api, notify }) {
  const canVote = useCan()("membership");
  const [busy, setBusy] = useState(false);
  const vote = async (v, support) => {
    setBusy(true);
    try {
      const r = await api.voteOnMember(v.account, support);
      notify(r.open ? "Vote enregistré" : `Vote enregistré, décision acquise : ${MEMBER_FR[r.status].toLowerCase()}`);
      await reload();
    } catch (e) {
      notify(e.message, "err");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="membership">
      <h3>Votes en cours ({votes.length})</h3>
      <p className="sub">Le coordinateur vérifie les dossiers, les membres décident : il faut 2/3 des membres actifs.</p>
      {votes.length === 0 && <div className="empty">Aucun vote en cours.</div>}
      {votes.length > 0 && !canVote && <p className="sub">Profil en lecture seule : le vote engage l'organisation, il est réservé à un responsable.</p>}
      {votes.map((v) => {
        const admission = v.kind === "admission";
        return (
          <div className="card pending" key={v.account}>
            <div className="pending-head">
              <div>
                <b>{admission ? "Admettre" : "Confirmer la suspension de"} {v.name || `org-${v.orgId.slice(2, 10)}`} ?</b>
                <div className="sub mono">compte {v.account}</div>
              </div>
              <span className="sub">jusqu'au {fmtDate(v.deadline)}</span>
            </div>
            <dl className="proof">
              <dt>{admission ? "Avis du coordinateur" : "Motif du coordinateur"}</dt>
              <dd>{admission && "favorable"}{v.justification && `${admission ? " : " : ""}${v.justification}`}{v.name === null && " (coordinateur injoignable : nom indisponible)"}</dd>
              {admission && <><dt>Rôles proposés</dt><dd>{Object.entries(v.roles).filter(([, x]) => x).map(([r]) => ROLE_FR[r]).join(", ")}</dd></>}
              <dt>Votes</dt><dd><VoteCount b={v} /></dd>
            </dl>
            {v.myVote !== null ? <p className="ok">Votre organisation a voté {v.myVote ? "pour" : "contre"}.</p>
              : !v.canVote ? <p className="sub">Votre organisation a été admise après l'ouverture de ce vote : elle n'y participe pas.</p>
              : (
                <div className="row">
                  <button disabled={busy || !canVote} onClick={() => vote(v, true)}>{admission ? "Pour l'admission" : "Confirmer la suspension"}</button>
                  <button className="danger" disabled={busy || !canVote} onClick={() => vote(v, false)}>{admission ? "Contre" : "Lever la suspension"}</button>
                </div>
              )}
          </div>
        );
      })}
    </div>
  );
}

/** Onglet du coordinateur : vérification des dossiers et décisions d'adhésion. */
function Membership({ api, notify }) {
  const canDecide = useCan()("membership");
  const [orgs, setOrgs] = useState(null);
  const [founding, setFounding] = useState(false);
  const [history, setHistory] = useState([]);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);
  const load = useCallback(() => Promise.all([api.organizations(), api.membershipHistory()])
    .then(([o, h]) => { setOrgs(o.organizations); setFounding(o.foundingOpen); setHistory(h); setErr(null); })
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
  const voting = orgs.filter((o) => o.ballot);
  const others = orgs.filter((o) => o.status !== "Pending" && o.status !== "Voting");
  return (
    <div className="membership">
      <h3>Demandes en attente ({pending.length})</h3>
      {pending.length === 0 && <div className="empty">Aucune demande d'adhésion en attente.</div>}
      {!canDecide && <p className="sub">Profil en lecture seule : les décisions sont réservées à un responsable.</p>}
      {pending.map((o) => <PendingCard key={o.account} o={o} founding={founding} busy={busy === o.account || !canDecide} decide={decide} />)}

      <h3>Votes des membres en cours ({voting.length})</h3>
      {voting.length === 0 ? <div className="empty">Aucun vote en cours.</div> : (
        <table>
          <thead><tr><th>Organisation</th><th>Objet</th><th>Votes</th><th>Échéance</th></tr></thead>
          <tbody>
            {voting.map((o) => (
              <tr key={o.account}>
                <td>{o.name || "—"}<div className="sub mono">{short(o.account)}</div></td>
                <td>{o.ballot.kind === "admission" ? "Admission" : "Confirmation de la suspension"}</td>
                <td><VoteCount b={o.ballot} /></td>
                <td>{fmtDate(o.ballot.deadline)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3>Membres</h3>
      <table>
        <thead><tr><th>Organisation</th><th>Identifiant opaque</th><th>Statut</th><th>Rôles</th><th>Contact</th><th></th></tr></thead>
        <tbody>
          {others.map((o) => (
            <MemberRow key={o.account} o={o} busy={busy === o.account || !canDecide} decide={decide} />
          ))}
        </tbody>
      </table>

      <h3>Historique (événements de la chaîne)</h3>
      <table>
        <thead><tr><th>Bloc</th><th>Événement</th><th>Organisation</th><th>Justification</th></tr></thead>
        <tbody>
          {history.map((h, k) => (
            <tr key={k}>
              <td>{h.block}</td>
              <td>{h.event}{h.roles && <div className="sub">{Object.entries(h.roles).filter(([, v]) => v).map(([r]) => ROLE_FR[r]).join(", ")}</div>}</td>
              <td>{h.name || (h.orgId ? `org-${h.orgId.slice(2, 10)}` : "")}<div className="sub mono">{short(h.account)}</div></td>
              <td>{h.justification ?? (h.justificationHash ? <span className="sub mono">{h.justificationHash.slice(0, 18)}…</span> : "")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PendingCard({ o, founding, busy, decide }) {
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
          onClick={() => decide(o, { action: "approve", justification: reason || "dossier vérifié", ...roles }, founding ? "Organisation admise" : "Avis favorable inscrit : le vote des membres est ouvert")}>
          {founding ? "Admettre (membre fondateur)" : "Avis favorable : ouvrir le vote"}
        </button>
      </div>
      <div className="row">
        <input className="grow" placeholder="Avis transmis aux membres (obligatoire pour un refus)" value={reason} onChange={(e) => setReason(e.target.value)} />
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
                onClick={() => decide(o, { action: "suspend", justification: reason }, "Membre suspendu ; les autres membres doivent confirmer")}>Suspendre</button>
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

function Login({ cfg, authErr, opening, onLogged, onJoin }) {
  const [loginName, setLoginName] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      onLogged(await login(BOUND_PORT, loginName, password));
    } catch (x) {
      setErr(x.status ? x.message : `agent injoignable sur le port ${BOUND_PORT}`);
    } finally {
      setBusy(false);
      setPassword("");
    }
  };
  const joinLink = onJoin && (
    <p className="join-link">Votre organisation n'est pas encore membre ?
      <button type="button" className="ghost" onClick={onJoin}>Rejoindre le consortium</button></p>
  );
  if (!cfg) {
    return <div className="login card"><h2>Connexion</h2>{authErr ? <p className="ko">{authErr}</p> : <p className="sub">Contact de l'agent…</p>}{authErr && joinLink}</div>;
  }
  if (cfg.mode === "new") {
    return (
      <div className="login card">
        <h2>Bienvenue</h2>
        <p>Cette machine est reliée au consortium, mais aucune organisation n'y est encore inscrite.</p>
        <button onClick={onJoin}>Rejoindre le consortium</button>
      </div>
    );
  }
  if (cfg.mode === "keycloak") {
    return (
      <div className="login card">
        <h2>Connexion</h2>
        {BOUND_PORT && <p className="sub">Agent de {cfg.name} · http://127.0.0.1:{BOUND_PORT}</p>}
        <p>L'identité des utilisateurs est gérée par le Keycloak du consortium ({cfg.keycloakUrl}). Votre compte détermine votre organisation.</p>
        {authErr && <p className="ko">{authErr}</p>}
        {authErr ? <button className="ghost" onClick={keycloakLogout}>Changer de compte</button>
          : <button onClick={keycloakLogin} disabled={opening}>{opening ? "Ouverture de votre espace…" : "Se connecter avec Keycloak"}</button>}
        {!opening && joinLink}
      </div>
    );
  }
  if (!BOUND_PORT) {
    return (
      <div className="login card">
        <h2>Connexion</h2>
        <p>Sans Keycloak, chaque agent gère ses propres comptes : lancez le dashboard de votre organisation avec <code>VITE_AGENT_PORT</code>.</p>
        {joinLink}
      </div>
    );
  }
  return (
    <form className="login card" onSubmit={submit}>
      <h2>Connexion</h2>
      <p className="sub">Agent de {cfg.name} · http://127.0.0.1:{BOUND_PORT}</p>
      <label>Identifiant<input autoComplete="username" value={loginName} onChange={(e) => setLoginName(e.target.value)} /></label>
      <label>Mot de passe<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {err && <p className="ko">{err}</p>}
      <button disabled={busy || !loginName || !password}>{busy ? "Connexion…" : "Se connecter"}</button>
      {joinLink}
    </form>
  );
}

/** Demande d'adhésion d'une nouvelle organisation, sans ligne de commande. */
function Join({ keycloak, onClose }) {
  const [f, setF] = useState({ name: "", contact: "", login: "", password: "", confirm: "" });
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    if (f.password !== f.confirm) { setErr("les deux mots de passe sont différents"); return; }
    setBusy(true);
    setErr(null);
    try {
      const r = await joinConsortium({ name: f.name, contact: f.contact, login: f.login, password: f.password });
      setDone(r);
    } catch (x) {
      setErr(x.message);
    } finally {
      setBusy(false);
    }
  };

  if (done) {
    return (
      <div className="login card">
        <h2>Demande envoyée</h2>
        <p><b>{done.name}</b> est maintenant en attente d'admission.</p>
        <ol className="steps">
          <li>Le coordinateur vérifie votre dossier, puis les membres du consortium votent.</li>
          <li>Connectez-vous avec <b>{done.login}</b> pour suivre la décision.</li>
          <li>Une fois admise, votre organisation peut publier et consulter des renseignements.</li>
        </ol>
        <p className="sub">Identifiant inscrit sur la blockchain : <span className="mono">{done.orgId}</span></p>
        {!done.agentReady && <p className="ko">Votre agent met du temps à démarrer : attendez une minute avant de vous connecter.</p>}
        <button onClick={keycloak ? keycloakLogin : onClose}>Se connecter</button>
        <button className="ghost" onClick={onClose}>Retour à l'accueil</button>
      </div>
    );
  }
  return (
    <form className="login card" onSubmit={submit}>
      <h2>Rejoindre le consortium</h2>
      <p className="sub">Le nom et le contact sont transmis au coordinateur ; seul le nom est montré aux membres, qui votent votre admission. Rien de tout cela n'est inscrit sur la blockchain.</p>
      <label>Nom de l'organisation
        <input required minLength={2} maxLength={60} value={f.name} onChange={set("name")} placeholder="Assurance Atlas" /></label>
      <label>Email de contact (équipe sécurité)
        <input required type="email" value={f.contact} onChange={set("contact")} placeholder="soc@atlas.example" /></label>
      <label>Votre identifiant de connexion
        <input required pattern="[a-z0-9][a-z0-9._\-]{2,39}" title="3 à 40 caractères : lettres minuscules, chiffres, point, tiret" autoComplete="username"
          value={f.login} onChange={set("login")} placeholder="atlas.responsable" /></label>
      <label>Mot de passe (10 caractères au moins)
        <input required type="password" minLength={10} autoComplete="new-password" value={f.password} onChange={set("password")} /></label>
      <label>Confirmer le mot de passe
        <input required type="password" minLength={10} autoComplete="new-password" value={f.confirm} onChange={set("confirm")} /></label>
      {err && <p className="ko">{err}</p>}
      <button disabled={busy}>{busy ? "Envoi de la demande… (environ 20 s)" : "Envoyer la demande"}</button>
      <button type="button" className="ghost" onClick={onClose} disabled={busy}>Annuler</button>
    </form>
  );
}
