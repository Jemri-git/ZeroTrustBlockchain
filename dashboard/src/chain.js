// Lecture directe de la blockchain (vue consortium) avec ethers.js, sans compte ni signature.
import { ethers } from "ethers";
import deployment from "../../contracts/deployments/besu.json";
import { directory } from "./api.js";

// La chaîne est lue par l'agent de l'organisation connectée, donc par son propre nœud Besu.
let agentPort;
let provider;
let contracts;

function init(port) {
  if (!provider || port !== agentPort) {
    agentPort = port;
    provider = new ethers.JsonRpcProvider(`http://127.0.0.1:${port}/rpc`, deployment.chainId, { staticNetwork: true });
    contracts = Object.fromEntries(
      Object.entries(deployment.contracts).map(([k, v]) => [k, new ethers.Contract(v.address, v.abi, provider)])
    );
  }
  return { provider, contracts };
}

const STATUS_FR = ["Aucun", "En attente", "Actif", "Suspendu", "Refusé", "Vote en cours"];

// Les noms ne sont pas sur la chaîne : ils viennent de l'annuaire du coordinateur.
// Sans annuaire, on affiche un nom court tiré de l'identifiant opaque.
async function namesOf(c, members) {
  let dir = [];
  try { dir = await directory(agentPort); } catch { /* annuaire hors ligne */ }
  const byAccount = Object.fromEntries(dir.map((e) => [e.account, e.name]));
  const names = {};
  await Promise.all(members.map(async (a) => {
    names[a] = byAccount[a] || `org-${(await c.participants.getParticipant(a)).orgId.slice(2, 10)}`;
  }));
  return names;
}

/** Classement des membres : réputation, contributions et solde de tokens. */
export async function consortiumView(port) {
  const { provider, contracts: c } = init(port);
  const members = await c.participants.members();
  const names = await namesOf(c, members);
  const rows = await Promise.all(
    members.map(async (addr) => {
      const p = await c.participants.getParticipant(addr);
      const [score, positive, negative] = await c.reputation.recordOf(addr);
      const balance = await c.token.balanceOf(addr);
      const submitted = await c.registry.intelOf(addr);
      return {
        address: addr,
        name: names[addr],
        orgId: p.orgId,
        status: STATUS_FR[Number(p.status)],
        reputation: Number(score),
        positive: Number(positive),
        negative: Number(negative),
        balance: Number(ethers.formatEther(balance)),
        submitted: submitted.length,
      };
    })
  );
  rows.sort((a, b) => b.reputation - a.reputation);
  const block = await provider.getBlockNumber();
  return { rows, block };
}

/** Derniers événements du registre (journal d'audit public). */
export async function recentEvents(port, limit = 15) {
  const { provider, contracts: c } = init(port);
  const latest = await provider.getBlockNumber();
  const from = Math.max(0, latest - 4900); // limite Besu : 5 000 blocs par requête
  const names = await namesOf(c, [...(await c.participants.members())]);
  const statusNames = ["Aucun", "En relecture", "Validé par les pairs", "Rejeté", "Retiré", "Non concluant (participation insuffisante)"];
  const [subs, finals, access, admitted, rejected, suspended, opened, voted, closed] = await Promise.all([
    c.registry.queryFilter(c.registry.filters.IntelSubmitted(), from, latest),
    c.validation.queryFilter(c.validation.filters.ReviewFinalized(), from, latest),
    c.access.queryFilter(c.access.filters.AccessGranted(), from, latest),
    c.participants.queryFilter(c.participants.filters.MemberApproved(), from, latest),
    c.participants.queryFilter(c.participants.filters.MembershipRejected(), from, latest),
    c.participants.queryFilter(c.participants.filters.MemberSuspended(), from, latest),
    c.participants.queryFilter(c.participants.filters.MemberVoteOpened(), from, latest),
    c.participants.queryFilter(c.participants.filters.MemberVoteCast(), from, latest),
    c.participants.queryFilter(c.participants.filters.MemberVoteClosed(), from, latest),
  ]);
  const who = (a) => names[a] || a;
  const items = [
    ...subs.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `${names[e.args.producer] || e.args.producer} publie le renseignement #${e.args.intelId}` })),
    ...finals.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `#${e.args.intelId} : ${statusNames[Number(e.args.outcome)]} (${e.args.approvals} pour, ${e.args.rejections} contre)` +
        (e.args.reward > 0n ? `, récompense ${Number(ethers.formatEther(e.args.reward)).toFixed(1)} CTI` : "") })),
    ...access.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `${names[e.args.consumer] || e.args.consumer} obtient l'accès au #${e.args.intelId}` })),
    ...admitted.map((e) => ({ block: e.blockNumber, tx: e.transactionHash, text: `${who(e.args.account)} rejoint le consortium` })),
    ...rejected.map((e) => ({ block: e.blockNumber, tx: e.transactionHash, text: `Demande d'adhésion refusée (org-${e.args.orgId.slice(2, 10)})` })),
    ...suspended.map((e) => ({ block: e.blockNumber, tx: e.transactionHash, text: `Le coordinateur suspend ${who(e.args.account)}` })),
    ...opened.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `Vote ouvert : ${e.args.kind === 0n ? "admission" : "suspension"} de ${who(e.args.account)} (${e.args.required} voix sur ${e.args.eligible})` })),
    ...voted.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `${who(e.args.voter)} vote ${e.args.support ? "pour" : "contre"} (${who(e.args.account)})` })),
    ...closed.map((e) => ({ block: e.blockNumber, tx: e.transactionHash,
      text: `Vote clos sur ${who(e.args.account)} : ${e.args.passed ? "approuvé" : "non approuvé"} (${e.args.approvals} pour, ${e.args.rejections} contre)` })),
  ];
  items.sort((a, b) => b.block - a.block);
  return items.slice(0, limit);
}
