// Simulation d'empoisonnement du consortium sur les vrais contrats (réseau Hardhat en mémoire).
//
//   npx hardhat run scripts/simulate-poisoning.js
//
// Variables d'environnement facultatives : SIM_ORGS (30), SIM_ROUNDS (600), SIM_SEED (42),
// SIM_ERROR (0.05 : taux d'erreur d'un relecteur honnête).
//
// Modèle :
//  - N organisations, une fraction f malveillante et coalisée ;
//  - à chaque tour, une organisation tirée uniformément publie un renseignement ;
//    le contrat tire 3 relecteurs pondérés par la réputation, qui votent ;
//  - honnêtes : publient du vrai, votent juste (avec un taux d'erreur e) ;
//  - stratégie « naïve » : les malveillants publient toujours du faux, approuvent le faux
//    de la coalition et rejettent le vrai des honnêtes ;
//  - stratégie « camouflée » : les malveillants publient 50 % de vrai pour garder leur
//    réputation, votent honnêtement sauf pour protéger le faux de la coalition.
// Les résultats sont écrits dans ../results/simulation.json et ../results/simulation-reputation.csv.

const fs = require("fs");
const path = require("path");
const { ethers, network } = require("hardhat");
const { deployAll, fakeKey, TLP, orgRequest } = require("../test/fixture");

const N = Number(process.env.SIM_ORGS || 30);
const ROUNDS = Number(process.env.SIM_ROUNDS || 600);
const SEED = Number(process.env.SIM_SEED || 42);
const ERR = Number(process.env.SIM_ERROR || 0.05);
const FRACTIONS = [0, 0.2, 0.33];
const STRATEGIES = ["naive", "camouflee"];
const SAMPLE_EVERY = 10;

// Générateur pseudo-aléatoire reproductible (mulberry32)
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Probabilité qu'un panel de k relecteurs tirés uniformément (sans réputation) parmi n candidats
// dont m malveillants contienne au moins `need` malveillants (loi hypergéométrique).
function choose(n, k) {
  if (k < 0 || k > n) return 0;
  let r = 1;
  for (let i = 1; i <= k; i++) r = (r * (n - k + i)) / i;
  return r;
}
function pAtLeast(n, m, k, need) {
  let p = 0;
  for (let x = need; x <= k; x++) p += (choose(m, x) * choose(n - m, k - x)) / choose(n, k);
  return p;
}

const avg = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0);
const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : null);

async function runScenario(fraction, strategy, signers) {
  await network.provider.send("hardhat_reset");
  const ctx = await deployAll();
  const orgs = signers.slice(1, N + 1);
  const nMal = Math.round(fraction * N);
  const malicious = new Set(orgs.slice(N - nMal).map((s) => s.address));

  for (let i = 0; i < orgs.length; i++) {
    await ctx.participants.connect(orgs[i]).requestMembership(...orgRequest(`sim-${i}`));
    await ctx.participants.approve(orgs[i].address, true, true, true);
  }

  const rand = rng(SEED + Math.round(fraction * 1000) + (strategy === "naive" ? 0 : 7));
  const byAddr = Object.fromEntries(orgs.map((s) => [s.address, s]));
  const thirds = [Math.floor(ROUNDS / 3), Math.floor((2 * ROUNDS) / 3)];
  const window = (r) => (r < thirds[0] ? 0 : r < thirds[1] ? 1 : 2);
  const stats = [0, 1, 2].map(() => ({
    fakeSubmitted: 0, fakeAccepted: 0, trueSubmitted: 0, trueRejected: 0, seats: 0, maliciousSeats: 0,
  }));
  const timeline = [];

  for (let round = 0; round < ROUNDS; round++) {
    const producer = orgs[Math.floor(rand() * orgs.length)];
    const prodMal = malicious.has(producer.address);
    const isFake = prodMal && (strategy === "naive" || rand() < 0.5);

    const now = (await ethers.provider.getBlock("latest")).timestamp;
    const tag = ethers.id(`${fraction}-${strategy}-${round}`);
    const tx = await ctx.registry
      .connect(producer)
      .submitIntel(`bafy-sim-${round}`, tag, tag, TLP.GREEN, "indicator", now - 3600);
    const rc = await tx.wait();
    const ev = rc.logs.map((l) => { try { return ctx.registry.interface.parseLog(l); } catch { return null; } })
      .find((e) => e && e.name === "IntelSubmitted");
    const id = ev.args.intelId;

    const reviewers = (await ctx.validation.getReview(id)).reviewers;
    const w = stats[window(round)];
    for (const rev of reviewers) {
      const revMal = malicious.has(rev);
      w.seats++;
      if (revMal) w.maliciousSeats++;
      let approve;
      if (!revMal) {
        approve = rand() < ERR ? isFake : !isFake;
      } else if (strategy === "naive") {
        approve = prodMal; // soutient la coalition, sabote les honnêtes
      } else {
        approve = prodMal ? true : !isFake; // honnête sauf pour couvrir la coalition
      }
      await (await ctx.validation.connect(byAddr[rev]).vote(id, approve, approve)).wait();
    }

    const r = await ctx.validation.getReview(id);
    if (isFake) {
      w.fakeSubmitted++;
      if (r.approved) w.fakeAccepted++;
    } else {
      w.trueSubmitted++;
      if (!r.approved) w.trueRejected++;
    }

    if ((round + 1) % SAMPLE_EVERY === 0) {
      const reps = await Promise.all(orgs.map((s) => ctx.reputation.reputationOf(s.address)));
      const h = [], m = [];
      orgs.forEach((s, i) => (malicious.has(s.address) ? m : h).push(Number(reps[i]) / 100));
      timeline.push({ round: round + 1, honest: avg(h), malicious: nMal ? avg(m) : null });
    }
  }

  const balances = await Promise.all(orgs.map((s) => ctx.token.balanceOf(s.address)));
  const hb = [], mb = [];
  orgs.forEach((s, i) => (malicious.has(s.address) ? mb : hb).push(Number(ethers.formatEther(balances[i]))));

  const total = stats.reduce((acc, s) => {
    for (const k of Object.keys(s)) acc[k] = (acc[k] || 0) + s[k];
    return acc;
  }, {});
  const summarize = (s) => ({
    fauxSoumis: s.fakeSubmitted,
    fauxAcceptesPct: pct(s.fakeAccepted, s.fakeSubmitted),
    vraisSoumis: s.trueSubmitted,
    vraisRejetesPct: pct(s.trueRejected, s.trueSubmitted),
    siegesMalveillantsPct: pct(s.maliciousSeats, s.seats),
  });

  // Référence théorique sans pondération par la réputation : probabilité qu'un faux
  // publié par un membre de la coalition obtienne au moins 2 complices sur 3 relecteurs.
  const baselineFake = nMal ? pAtLeast(N - 1, nMal - 1, 3, 2) : null;

  return {
    fractionMalveillante: fraction,
    malveillants: nMal,
    strategie: strategy,
    total: summarize(total),
    parTiers: stats.map(summarize),
    referenceSansReputationFauxAcceptesPct: baselineFake === null ? null : Math.round(1000 * baselineFake) / 10,
    reputationFinale: timeline[timeline.length - 1],
    soldeMoyenCTI: { honnetes: Math.round(avg(hb)), malveillants: nMal ? Math.round(avg(mb)) : null },
    timeline,
  };
}

async function main() {
  const signers = await ethers.getSigners();
  if (signers.length < N + 1) throw new Error(`Il faut ${N + 1} comptes Hardhat, ${signers.length} disponibles`);
  console.log(`Simulation : ${N} organisations, ${ROUNDS} publications par scénario, erreur honnête ${ERR * 100} %`);

  const results = [];
  for (const strategy of STRATEGIES) {
    for (const f of FRACTIONS) {
      if (f === 0 && strategy !== STRATEGIES[0]) continue;
      const t0 = Date.now();
      const res = await runScenario(f, strategy, signers);
      results.push(res);
      const t = res.total;
      console.log(
        `${strategy.padEnd(9)} f=${String(Math.round(f * 100)).padStart(2)} %  ` +
          `faux acceptés ${t.fauxAcceptesPct ?? "-"} % (tiers : ${res.parTiers.map((p) => p.fauxAcceptesPct ?? "-").join(" / ")}, ` +
          `sans réputation ${res.referenceSansReputationFauxAcceptesPct ?? "-"} %)  ` +
          `vrais rejetés ${t.vraisRejetesPct} %  sièges malveillants ${res.parTiers.map((p) => p.siegesMalveillantsPct).join(" / ")} %  ` +
          `réputation H/M ${res.reputationFinale.honest.toFixed(1)} / ${res.reputationFinale.malicious?.toFixed(1) ?? "-"}  ` +
          `[${((Date.now() - t0) / 1000).toFixed(0)} s]`
      );
    }
  }

  const outDir = path.join(__dirname, "..", "..", "results");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, "simulation.json"),
    JSON.stringify({ parametres: { organisations: N, publications: ROUNDS, graine: SEED, erreurHonnete: ERR }, scenarios: results }, null, 2)
  );
  const rows = ["strategie,fraction,tour,reputation_honnetes,reputation_malveillants"];
  for (const r of results)
    for (const p of r.timeline)
      rows.push(`${r.strategie},${r.fractionMalveillante},${p.round},${p.honest.toFixed(2)},${p.malicious === null ? "" : p.malicious.toFixed(2)}`);
  fs.writeFileSync(path.join(outDir, "simulation-reputation.csv"), rows.join("\n") + "\n");
  console.log(`Résultats écrits dans ${outDir}`);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
