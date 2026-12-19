const { ethers } = require("hardhat");

const TLP = { CLEAR: 0, GREEN: 1, AMBER: 2, RED: 3 };
const STATUS = { None: 0, PendingReview: 1, Validated: 2, Rejected: 3, Revoked: 4, Inconclusive: 5 };
const DAY = 24 * 60 * 60;

// Fausse clé publique secp256k1 non compressée (65 octets, préfixe 0x04)
const fakeKey = (seed) => "0x04" + ethers.keccak256(ethers.toUtf8Bytes(`k1-${seed}`)).slice(2) + ethers.keccak256(ethers.toUtf8Bytes(`k2-${seed}`)).slice(2);

// Demande d'adhésion de test : identifiant opaque, empreinte de dossier et clé de chiffrement
const orgRequest = (seed) => [
  ethers.keccak256(ethers.toUtf8Bytes(`org-${seed}`)),
  ethers.keccak256(ethers.toUtf8Bytes(`dossier-${seed}`)),
  fakeKey(seed),
];

// Par défaut, toutes les organisations de test sont des fondatrices : les tests du vote
// d'adhésion passent une limite plus basse.
async function deployAll({ founders = 100, votePeriod = 7 * DAY } = {}) {
  const [admin, bank, hospital, telecom, cert, mallory, outsider] = await ethers.getSigners();

  const participants = await ethers.deployContract("ParticipantRegistry", [admin.address, founders, votePeriod]);
  const reputation = await ethers.deployContract("ReputationManager", [admin.address]);
  const token = await ethers.deployContract("CTIToken", [admin.address]);
  const registry = await ethers.deployContract("CTIRegistry", [admin.address, await participants.getAddress()]);
  const validation = await ethers.deployContract("ValidationManager", [
    admin.address,
    await participants.getAddress(),
    await registry.getAddress(),
    await reputation.getAddress(),
    await token.getAddress(),
  ]);
  const access = await ethers.deployContract("AccessManager", [
    admin.address,
    await participants.getAddress(),
    await registry.getAddress(),
    await validation.getAddress(),
    await token.getAddress(),
  ]);

  // Attente du minage : instantané en local, nécessaire sur Besu (scripts de mesure)
  for (const c of [participants, reputation, token, registry, validation, access]) await c.waitForDeployment();
  const vAddr = await validation.getAddress();
  await (await registry.setValidationManager(vAddr)).wait();
  await (await reputation.grantRole(await reputation.UPDATER_ROLE(), vAddr)).wait();
  await (await token.grantRole(await token.MINTER_ROLE(), vAddr)).wait();

  return { admin, bank, hospital, telecom, cert, mallory, outsider, participants, reputation, token, registry, validation, access };
}

/// Déploiement + adhésion de 5 organisations (dont un acteur malveillant), toutes
/// contributrices, relectrices et consommatrices.
async function deployWithMembers(options) {
  const ctx = await deployAll(options);
  const orgs = { bank: "Banque", hospital: "Hôpital", telecom: "Télécom", cert: "CERT", mallory: "Mallory Corp" };
  for (const [key, name] of Object.entries(orgs)) {
    await ctx.participants.connect(ctx[key]).requestMembership(...orgRequest(key));
    await ctx.participants.approve(ctx[key].address, true, true, true);
  }
  ctx.members = [ctx.bank, ctx.hospital, ctx.telecom, ctx.cert, ctx.mallory];
  return ctx;
}

let counter = 0;
async function submit(ctx, signer, { tlp = TLP.GREEN, ageSeconds = 3600, dedup } = {}) {
  counter++;
  const now = (await ethers.provider.getBlock("latest")).timestamp;
  const dedupKey = dedup || ethers.keccak256(ethers.toUtf8Bytes(`dedup-${counter}`));
  const cipherHash = ethers.keccak256(ethers.toUtf8Bytes(`cipher-${counter}`));
  const tx = await ctx.registry
    .connect(signer)
    .submitIntel(`bafy-test-cid-${counter}`, cipherHash, dedupKey, tlp, "indicator", now - ageSeconds);
  const receipt = await tx.wait();
  const ev = receipt.logs.map((l) => { try { return ctx.registry.interface.parseLog(l); } catch { return null; } })
    .find((e) => e && e.name === "IntelSubmitted");
  return { id: ev.args.intelId, dedupKey, cipherHash };
}

async function reviewersOf(ctx, id) {
  const r = await ctx.validation.getReview(id);
  const byAddr = Object.fromEntries(ctx.members.map((m) => [m.address, m]));
  return r.reviewers.map((a) => byAddr[a]);
}

module.exports = { TLP, STATUS, DAY, fakeKey, orgRequest, deployAll, deployWithMembers, submit, reviewersOf };
