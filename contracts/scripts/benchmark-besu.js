// Banc de charge sur le réseau Besu QBFT (4 validateurs, bloc toutes les 2 s).
//
//   npx hardhat run scripts/benchmark-besu.js --network besu
//
// Le script déploie sa propre instance des contrats et 5 organisations de test créées pour
// l'occasion : la démo (deployments/besu.json) et les comptes des agents ne sont pas touchés.
// Les transactions sont signées à l'avance puis envoyées au rythme visé, pour mesurer le
// réseau et non la signature. Chaque émetteur passe par le nœud RPC de son organisation
// (répartition sur les 4 nœuds) et chaque palier utilise de nouveaux émetteurs, pour qu'un
// échec d'envoi à un palier ne bloque pas les nonces du suivant.
// Variables facultatives : BENCH_RATES ("5,10,20,40,80,160"), BENCH_SECONDS (15 : durée
// d'envoi par palier), BENCH_RPCS (les 4 nœuds : ports 8545, 8555, 8565, 8575).
//
// Métriques (inspirées de Hyperledger Caliper) : taux d'envoi réel, débit confirmé,
// latence de confirmation (envoi → bloc observé), taux de succès. Résultats : ../results/besu-benchmark.json

const fs = require("fs");
const path = require("path");
const { ethers, network } = require("hardhat");
const { deployAll, fakeKey, TLP, orgRequest } = require("../test/fixture");

const RATES = (process.env.BENCH_RATES || "5,10,20,40,80,160").split(",").map(Number);
const SECONDS = Number(process.env.BENCH_SECONDS || 15);
const RPCS = (process.env.BENCH_RPCS || "8545,8555,8565,8575").split(",").map((p) => (p.startsWith("http") ? p : `http://127.0.0.1:${p}`));
const SENDERS = 5;
const GAS_LIMIT = 1_500_000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quantile = (xs, q) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : null;
};
const r1 = (x) => (x === null ? null : Math.round(x * 10) / 10);

// Observe les nouveaux blocs toutes les 100 ms et note l'heure où chaque transaction y apparaît.
function blockWatcher(provider, seen) {
  let stop = false;
  let last = null;
  const loop = (async () => {
    while (!stop) {
      const n = await provider.getBlockNumber();
      if (last === null) last = n;
      for (let b = last + 1; b <= n; b++) {
        const blk = await provider.getBlock(b);
        const t = Date.now();
        for (const h of blk.transactions) if (!seen.has(h)) seen.set(h, { t, block: b });
      }
      last = n;
      await sleep(100);
    }
  })();
  return { stop: async () => { stop = true; await loop; } };
}

async function main() {
  if (network.name !== "besu") throw new Error("À lancer avec --network besu");
  const nodes = RPCS.map((u) => new ethers.JsonRpcProvider(u, 1337, { staticNetwork: true }));
  const provider = nodes[0];

  console.log("Déploiement d'une instance dédiée au banc de charge…");
  const ctx = await deployAll();
  const registryAddr = await ctx.registry.getAddress();
  // Attente que le réseau ait absorbé l'arriéré (2 blocs vides consécutifs, au plus 5 min)
  async function drain() {
    for (let empty = 0, t = Date.now(); empty < 2 && Date.now() - t < 300_000; ) {
      try {
        const n = await provider.getBlockNumber();
        await sleep(2100);
        const blk = await provider.getBlock(n + 1);
        empty = blk && blk.transactions.length === 0 ? empty + 1 : 0;
      } catch {
        await sleep(2000);
      }
    }
  }

  let joined = 0;
  async function newSenders() {
    const ws = Array.from({ length: SENDERS }, () => ethers.Wallet.createRandom().connect(ethers.provider));
    await Promise.all(ws.map(async (w) => {
      const i = joined++;
      await (await ctx.participants.connect(w).requestMembership(...orgRequest(`bench-${w.address}`), { gasPrice: 0 })).wait();
    }));
    for (const w of ws) await (await ctx.participants.approve(w.address, true, true, true)).wait();
    return ws;
  }
  console.log(`Instance prête (registre ${registryAddr}), ${SENDERS} émetteurs par palier, ${nodes.length} nœuds RPC.`);

  const iface = ctx.registry.interface;
  const results = [];
  let counter = 0;

  for (const rate of RATES) {
    await drain();
    const wallets = await newSenders();
    const nonces = wallets.map(() => 1);
    const total = rate * SECONDS;
    const now = Math.floor(Date.now() / 1000);
    // Pré-signature
    const signed = [];
    for (let i = 0; i < total; i++) {
      const w = wallets[i % SENDERS];
      const tag = ethers.id(`bench-${Date.now()}-${counter++}`);
      const data = iface.encodeFunctionData("submitIntel", [`bafy-bench-${counter}`, tag, tag, TLP.GREEN, "indicator", now - 3600]);
      const raw = await w.signTransaction({
        to: registryAddr, data, nonce: nonces[i % SENDERS]++, gasLimit: GAS_LIMIT, gasPrice: 0, chainId: 1337, type: 0,
      });
      signed.push({ raw, hash: ethers.keccak256(raw), node: nodes[(i % SENDERS) % nodes.length] });
    }

    const seen = new Map();
    const watcher = blockWatcher(provider, seen);
    const sentAt = new Map();
    const sendErrors = [];
    const t0 = Date.now();
    const pending = [];
    for (let i = 0; i < total; i++) {
      const target = t0 + (i * 1000) / rate;
      const wait = target - Date.now();
      if (wait > 0) await sleep(wait);
      const { raw, hash, node } = signed[i];
      sentAt.set(hash, Date.now());
      pending.push(node.send("eth_sendRawTransaction", [raw]).catch((e) => sendErrors.push(e.shortMessage || e.message)));
    }
    await Promise.all(pending);
    const sendDuration = (Date.now() - t0) / 1000;

    // Attente des confirmations (au plus 60 s après le dernier envoi)
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline && signed.some((s) => !seen.has(s.hash))) await sleep(200);
    await watcher.stop();

    const receipts = await Promise.all(signed.filter((s) => seen.has(s.hash)).map((s) => provider.getTransactionReceipt(s.hash)));
    const ok = receipts.filter((rc) => rc && rc.status === 1);
    const lat = ok.map((rc) => (seen.get(rc.hash).t - sentAt.get(rc.hash)) / 1000);
    const firstSend = Math.min(...sentAt.values());
    const lastConfirm = ok.length ? Math.max(...ok.map((rc) => seen.get(rc.hash).t)) : firstSend;
    const blocks = new Set(ok.map((rc) => rc.blockNumber));

    const res = {
      tauxVise: rate,
      envoyees: total,
      tauxEnvoiReel: r1(total / sendDuration),
      confirmeesOk: ok.length,
      echecs: total - ok.length,
      erreursEnvoi: sendErrors.length,
      debitConfirme: ok.length ? r1(ok.length / ((lastConfirm - firstSend) / 1000)) : 0,
      latenceMoyenne: r1(lat.reduce((a, b) => a + b, 0) / (lat.length || 1)),
      latenceMediane: r1(quantile(lat, 0.5)),
      latenceP95: r1(quantile(lat, 0.95)),
      latenceMax: lat.length ? r1(Math.max(...lat)) : null,
      blocsUtilises: blocks.size,
      gasMoyenParTx: Math.round(ok.reduce((a, rc) => a + Number(rc.gasUsed), 0) / (ok.length || 1)),
    };
    results.push(res);
    console.log(
      `palier ${String(rate).padStart(3)} tx/s : envoyé ${res.tauxEnvoiReel} tx/s, confirmé ${res.debitConfirme} tx/s, ` +
        `succès ${ok.length}/${total}${ok.length < total ? " (le reste non confirmé sous 60 s)" : ""}, latence moy ${res.latenceMoyenne} s / p95 ${res.latenceP95} s / max ${res.latenceMax} s`
    );
    if (sendErrors.length) console.log(`  erreurs d'envoi : ${[...new Set(sendErrors)].slice(0, 3).join(" | ")}`);
  }

  await drain();

  // Lectures (eth_call) : getIntel en parallèle, 20 requêtes simultanées
  const reg = new ethers.Contract(registryAddr, iface, provider);
  const count = Number(await reg.intelCount());
  const READS = 1000;
  let next = 0;
  const readLat = [];
  let readErrors = 0;
  const tr = Date.now();
  await Promise.all(Array.from({ length: 20 }, async () => {
    while (next < READS) {
      const id = (next++ % count) + 1;
      const s = Date.now();
      try {
        await reg.getIntel(id);
        readLat.push(Date.now() - s);
      } catch {
        readErrors++;
      }
    }
  }));
  const reads = {
    requetes: READS,
    erreurs: readErrors,
    debit: r1(READS / ((Date.now() - tr) / 1000)),
    latenceMoyenneMs: r1(readLat.reduce((a, b) => a + b, 0) / readLat.length),
    latenceP95Ms: quantile(readLat, 0.95),
  };
  console.log(`lectures getIntel : ${reads.debit} req/s, latence moy ${reads.latenceMoyenneMs} ms, p95 ${reads.latenceP95Ms} ms`);

  const outDir = path.join(__dirname, "..", "..", "results");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, "besu-benchmark.json"),
    JSON.stringify({ reseau: "Besu 24.12.2, QBFT, 4 validateurs Docker sur une machine, bloc 2 s", operation: "CTIRegistry.submitIntel", ecritures: results, lectures: reads }, null, 2)
  );
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
