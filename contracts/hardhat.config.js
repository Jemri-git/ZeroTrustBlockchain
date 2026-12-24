require("@nomicfoundation/hardhat-toolbox");

// Comptes de démonstration du réseau Besu local (voir network/accounts.json).
// Ce sont des clés de laboratoire publiques : ne jamais les utiliser ailleurs.
let besuAccounts = [];
try {
  besuAccounts = require("../network/accounts.json").map((a) => a.privateKey).filter(Boolean); // vide si les clés sont dans Vault
} catch (_) {
  // fichier absent tant que le réseau n'a pas été généré
}

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: {
    version: "0.8.24",
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: "paris",
    },
  },
  networks: {
    // 41 comptes pour la simulation d'empoisonnement (1 coordinateur + 40 organisations)
    hardhat: { accounts: { count: 41 } },
    besu: {
      url: process.env.BESU_RPC_URL || "http://127.0.0.1:8545",
      chainId: 1337,
      accounts: besuAccounts,
      gasPrice: 0,
    },
  },
  mocha: { timeout: 120000 },
};
