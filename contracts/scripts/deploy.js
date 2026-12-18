// Déploie les 6 contrats CTI-Chain, les relie entre eux et écrit
// deployments/<réseau>.json (adresses + ABI) pour l'agent et le dashboard.
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const { ethers, network } = hre;
  const [admin] = await ethers.getSigners();
  console.log(`Réseau : ${network.name} | coordinateur : ${admin.address}`);

  const deploy = async (name, ...args) => {
    const c = await ethers.deployContract(name, args);
    await c.waitForDeployment();
    console.log(`  ${name.padEnd(20)} ${await c.getAddress()}`);
    return c;
  };

  // Adhésion : fondateurs admis par le coordinateur seul, puis vote des membres (7 jours par défaut)
  const founders = Number(process.env.FOUNDER_LIMIT || 5);
  const votePeriod = Number(process.env.MEMBER_VOTE_SECONDS || 7 * 24 * 3600);
  const participants = await deploy("ParticipantRegistry", admin.address, founders, votePeriod);
  const reputation = await deploy("ReputationManager", admin.address);
  const token = await deploy("CTIToken", admin.address);
  const registry = await deploy("CTIRegistry", admin.address, await participants.getAddress());
  const validation = await deploy(
    "ValidationManager",
    admin.address,
    await participants.getAddress(),
    await registry.getAddress(),
    await reputation.getAddress(),
    await token.getAddress()
  );
  const access = await deploy(
    "AccessManager",
    admin.address,
    await participants.getAddress(),
    await registry.getAddress(),
    await validation.getAddress(),
    await token.getAddress()
  );

  // Câblage des rôles entre contrats
  const vAddr = await validation.getAddress();
  await (await registry.setValidationManager(vAddr)).wait();
  await (await reputation.grantRole(await reputation.UPDATER_ROLE(), vAddr)).wait();
  await (await token.grantRole(await token.MINTER_ROLE(), vAddr)).wait();

  // Fenêtre de relecture courte en démonstration (configurable)
  const window = Number(process.env.REVIEW_WINDOW_SECONDS || 0);
  if (window > 0) {
    await (
      await validation.setParameters(3, 2, 3, window, ethers.parseEther("100"), ethers.parseEther("10"), 5000, 2500, 2500)
    ).wait();
    console.log(`  fenêtre de relecture : ${window} s`);
  }

  console.log(`  membres fondateurs : ${founders} | durée d'un vote d'adhésion : ${votePeriod} s`);

  const contracts = { participants, reputation, token, registry, validation, access };
  const names = {
    participants: "ParticipantRegistry",
    reputation: "ReputationManager",
    token: "CTIToken",
    registry: "CTIRegistry",
    validation: "ValidationManager",
    access: "AccessManager",
  };
  const out = {
    network: network.name,
    chainId: Number((await ethers.provider.getNetwork()).chainId),
    admin: admin.address,
    deployedAt: new Date().toISOString(),
    contracts: {},
  };
  for (const [key, c] of Object.entries(contracts)) {
    const artifact = await hre.artifacts.readArtifact(names[key]);
    out.contracts[key] = { name: names[key], address: await c.getAddress(), abi: artifact.abi };
  }

  const dir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${network.name}.json`);
  fs.writeFileSync(file, JSON.stringify(out, null, 2));
  console.log(`Adresses et ABI écrites dans ${file}`);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
