// Coût en gas de chaque opération, et évolution de submitIntel avec la taille du consortium.
//
//   npx hardhat run scripts/measure-gas.js
//
// Résultats écrits dans ../results/gas.json. Sur le réseau du consortium le prix du gas est
// nul : le gas mesure ici la charge de calcul et de stockage, pas un coût financier.

const fs = require("fs");
const path = require("path");
const { ethers, network } = require("hardhat");
const { deployAll, fakeKey, TLP, orgRequest } = require("../test/fixture");

const gasOf = async (txPromise) => Number((await (await txPromise).wait()).gasUsed);

async function join(ctx, signer, i) {
  const request = await gasOf(ctx.participants.connect(signer).requestMembership(...orgRequest(`gas-${i}-${Math.random()}`)));
  const approve = await gasOf(ctx.participants.approve(signer.address, true, true, true));
  return { request, approve };
}

async function submit(ctx, signer, n, tlp = TLP.GREEN) {
  const now = (await ethers.provider.getBlock("latest")).timestamp;
  const tag = ethers.id(`gas-${n}-${Math.random()}`);
  const rc = await (await ctx.registry
    .connect(signer)
    .submitIntel("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi", tag, tag, tlp, "indicator", now - 3600)).wait();
  const ev = rc.logs.map((l) => { try { return ctx.registry.interface.parseLog(l); } catch { return null; } })
    .find((e) => e && e.name === "IntelSubmitted");
  return { id: ev.args.intelId, gas: Number(rc.gasUsed) };
}

async function main() {
  const signers = await ethers.getSigners();
  const results = { operations: {}, deploiement: {}, submitSelonTaille: [] };

  // --- déploiement
  await network.provider.send("hardhat_reset");
  const ctx = await deployAll();
  for (const name of ["participants", "reputation", "token", "registry", "validation", "access"]) {
    const tx = ctx[name].deploymentTransaction();
    results.deploiement[name] = Number((await tx.wait()).gasUsed);
  }

  // --- adhésion de 5 organisations
  const orgs = signers.slice(1, 6);
  const joins = [];
  for (let i = 0; i < orgs.length; i++) joins.push(await join(ctx, orgs[i], i));
  results.operations["ParticipantRegistry.requestMembership"] = joins[0].request;
  results.operations["ParticipantRegistry.approve"] = joins[0].approve;

  // --- vote des 5 membres sur une candidate (4 voix nécessaires : la dernière l'admet)
  const candidate = signers[7];
  await (await ctx.participants.connect(candidate).requestMembership(...orgRequest("gas-candidate"))).wait();
  results.operations["ParticipantRegistry.openAdmissionVote (5 membres)"] =
    await gasOf(ctx.participants.openAdmissionVote(candidate.address, true, false, true, ethers.id("avis")));
  const memberVotes = [];
  for (const o of orgs.slice(0, 4)) memberVotes.push(await gasOf(ctx.participants.connect(o).voteOnMember(candidate.address, true)));
  results.operations["ParticipantRegistry.voteOnMember"] = memberVotes[1];
  results.operations["ParticipantRegistry.voteOnMember (dernier vote + admission)"] = memberVotes[3];

  // --- publication AMBER, relecture, accès
  const byAddr = Object.fromEntries(orgs.map((s) => [s.address, s]));
  const { id, gas } = await submit(ctx, orgs[0], 1, TLP.AMBER);
  results.operations["CTIRegistry.submitIntel (5 membres, tirage de 3 relecteurs)"] = gas;
  const reviewers = (await ctx.validation.getReview(id)).reviewers;
  const envelope = ethers.hexlify(ethers.randomBytes(125)); // taille d'une enveloppe ECIES réelle
  results.operations["AccessManager.deliverKey (enveloppe 125 octets)"] =
    await gasOf(ctx.access.connect(orgs[0]).deliverKey(id, reviewers[0], envelope));
  results.operations["ValidationManager.vote"] = await gasOf(ctx.validation.connect(byAddr[reviewers[0]]).vote(id, true, true));
  await ctx.validation.connect(byAddr[reviewers[1]]).vote(id, true, false);
  results.operations["ValidationManager.vote (dernier vote + clôture, réputation, récompenses)"] =
    await gasOf(ctx.validation.connect(byAddr[reviewers[2]]).vote(id, true, true));

  const consumer = orgs.find((s) => s.address !== orgs[0].address && !reviewers.includes(s.address)) || orgs[1];
  await ctx.token.grantInitialBalance(consumer.address, ethers.parseEther("50"));
  await ctx.token.connect(consumer).approve(await ctx.access.getAddress(), ethers.MaxUint256);
  results.operations["AccessManager.requestAccess (AMBER, paiement de 5 CTI)"] =
    await gasOf(ctx.access.connect(consumer).requestAccess(id));

  // --- clôture après échéance sans vote, publication CLEAR, révocation
  const late = await submit(ctx, orgs[0], 2, TLP.CLEAR);
  await network.provider.send("evm_increaseTime", [2 * 24 * 3600]);
  await network.provider.send("evm_mine");
  results.operations["ValidationManager.finalize (après échéance, aucun vote)"] = await gasOf(ctx.validation.finalize(late.id));

  const clear = await submit(ctx, orgs[0], 3, TLP.CLEAR);
  const rv = (await ctx.validation.getReview(clear.id)).reviewers;
  for (const r of rv) await ctx.validation.connect(byAddr[r]).vote(clear.id, true, true);
  results.operations["AccessManager.publishClearKey"] =
    await gasOf(ctx.access.connect(orgs[0]).publishClearKey(clear.id, ethers.hexlify(ethers.randomBytes(32))));
  results.operations["CTIRegistry.revoke"] = await gasOf(ctx.registry.connect(orgs[0]).revoke(clear.id));

  // --- submitIntel selon la taille du consortium (tirage pondéré en O(n))
  for (const size of [5, 10, 20, 40]) {
    await network.provider.send("hardhat_reset");
    const c = await deployAll();
    const members = signers.slice(1, size + 1);
    for (let i = 0; i < members.length; i++) await join(c, members[i], i);
    const samples = [];
    for (let k = 0; k < 5; k++) samples.push((await submit(c, members[k % members.length], k)).gas);
    results.submitSelonTaille.push({ membres: size, gasMoyen: Math.round(samples.reduce((a, b) => a + b) / samples.length) });
  }

  for (const [k, v] of Object.entries(results.deploiement)) console.log(`déploiement ${k.padEnd(14)} ${v.toLocaleString("fr-FR")}`);
  for (const [k, v] of Object.entries(results.operations)) console.log(`${k.padEnd(72)} ${v.toLocaleString("fr-FR")}`);
  for (const s of results.submitSelonTaille) console.log(`submitIntel avec ${String(s.membres).padStart(2)} membres : ${s.gasMoyen.toLocaleString("fr-FR")}`);

  const outDir = path.join(__dirname, "..", "..", "results");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "gas.json"), JSON.stringify(results, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
