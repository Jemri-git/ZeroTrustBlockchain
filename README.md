# CTI-Chain

Prototype de **partage sécurisé et décentralisé de Threat Intelligence par blockchain**.

Un consortium de quatre organisations (banque, hôpital, télécom, CERT), plus un acteur malveillant simulé, s'échange des indicateurs de compromission :

- sans serveur central ;
- avec un contenu chiffré hors chaîne ;
- avec des preuves inscrites sur une blockchain permissionnée ;
- avec une relecture par les pairs, une réputation et une récompense en tokens.

```
Dashboard React (ethers.js)  ──►  Agent CTI de l'organisation (Python / FastAPI)
                                    MISP / flux → STIX 2.1 → anonymisation → AES-256-GCM → IPFS
                                                                  │
                                    6 smart contracts Solidity ◄──┘ (transactions signées)
                                                                  │
                    4 nœuds Hyperledger Besu (QBFT)  +  nœud IPFS privé (paquets chiffrés)
```

## Arborescence

| Dossier | Contenu |
|---|---|
| `contracts/` | Contrats Solidity, tests Hardhat, script de déploiement |
| `network/` | Génération et `docker-compose` du réseau Besu QBFT + IPFS |
| `agent/` | Agent CTI Python : cryptographie, STIX, IPFS, Web3, API locale, CLI, tests |
| `dashboard/` | Interface React (Vite) |

## Prérequis

- Docker Desktop (démarré)
- Node.js 20 ou plus
- Python 3.11 ou plus

## Démarrage

Toutes les commandes se lancent depuis la racine `cti-chain`.

```powershell
# 1. Environnement Python de l'agent
python -m venv agent\.venv
agent\.venv\Scripts\python -m pip install -r agent\requirements.txt

# 2. Réseau : comptes de démo, genèse QBFT, clés des validateurs, clé du consortium,
#    mot de passe admin Keycloak ; puis Besu, IPFS et Keycloak (http://127.0.0.1:8080)
agent\.venv\Scripts\python network\setup_network.py
docker compose -f network\docker-compose.yml up -d

# 3. Contrats : tests puis déploiement sur Besu (fenêtre de relecture de 5 min en démo)
cd contracts; npm install; npx hardhat test
$env:REVIEW_WINDOW_SECONDS=300; npx hardhat run scripts/deploy.js --network besu; cd ..

# 4. Adhésion des 5 organisations de démonstration, puis lancement des agents :
#    coordinateur (8100), organisations (8101 à 8105) et organisations inscrites avec join
cd agent
.venv\Scripts\python -m ctiagent onboard
.venv\Scripts\python ..\network\setup_keycloak.py demo-users   # utilisateurs Keycloak de démo
.venv\Scripts\python -m ctiagent serve-all

# 5. Dashboard (autre terminal) : http://127.0.0.1:5173
cd dashboard; npm install; npm run dev
```

### Flux abuse.ch (facultatif)

- **URLhaus** exige depuis le 21/10/2026 une Auth-Key abuse.ch gratuite, à créer sur https://auth.abuse.ch/. Définissez-la avant de lancer les agents, sinon le bouton « Importer URLhaus » affiche un message d'explication :

  ```powershell
  $env:CTI_ABUSECH_KEY = "votre-cle"
  ```

  La clé figure dans l'URL d'export d'abuse.ch : l'agent ne journalise donc pas les URL de ses requêtes HTTP, et ses messages d'erreur ne la reprennent jamais.
- **Feodo Tracker** n'exige pas de clé, mais abuse.ch indique que ce jeu de données est actuellement presque vide (une seule IP, non mise à jour depuis mars 2026).

Pour repartir de zéro :
1. `docker compose -f network\docker-compose.yml down -v`
2. `python network\setup_network.py --force`
3. Supprimer `agent\data`.
4. Reprendre à l'étape 3.

## Utilisateurs et profils

L'identité des utilisateurs est gérée par **Keycloak** (realm `cti-chain`, http://127.0.0.1:8080). Le dashboard connecte l'utilisateur par OpenID Connect (code d'autorisation + PKCE), puis envoie son jeton d'accès à l'agent.

L'agent vérifie chaque jeton :
- la signature, avec les clés publiques de Keycloak ;
- l'émetteur, l'audience `cti-agent` et l'expiration ;
- l'organisation de l'utilisateur (attribut `cti_org`), qui doit être celle de l'agent. Sinon, la requête est refusée (HTTP 403).

Le profil vient du rôle de realm de l'utilisateur :

| Profil (rôle Keycloak) | Peut faire |
|---|---|
| lecteur | consulter le catalogue, lire et exporter les renseignements déjà accessibles |
| analyste | + publier, importer des sources (abuse.ch, MISP), relire et voter, exporter vers MISP |
| responsable | + engager l'organisation : payer un accès en tokens CTI, retirer une publication ; sur l'agent du coordinateur, décider des adhésions |

```powershell
agent\.venv\Scripts\python network\setup_keycloak.py demo-users                # lecteur / analyste / responsable de chaque organisation
agent\.venv\Scripts\python network\setup_keycloak.py add-user --org bank --login alice --profile analyste
agent\.venv\Scripts\python network\setup_keycloak.py remove-user --login alice
```

- `demo-users` crée les comptes `<organisation>.lecteur`, `<organisation>.analyste` et `<organisation>.responsable` (par exemple `bank.analyste`, `admin.responsable` pour le coordinateur). Leurs mots de passe aléatoires sont dans `agent\data\demo-credentials.txt`, hors dépôt et réservé au laboratoire.
- Après une adhésion avec `join`, `add-user --org <identifiant>` crée les utilisateurs de la nouvelle organisation.
- La console d'administration est sur http://127.0.0.1:8080/admin. Le compte `admin` a son mot de passe dans `network\.env`. On peut aussi y gérer les utilisateurs : attribut `cti_org` et rôle de realm.
- Le realm impose des mots de passe d'au moins 10 caractères. Après 5 échecs, l'identifiant est bloqué temporairement.
- Un jeton d'accès dure 5 minutes et le dashboard le renouvelle tout seul. La session Keycloak dure 8 heures au plus, et 30 minutes sans activité.
- Désactiver un utilisateur dans Keycloak bloque son renouvellement. Son jeton en cours reste valable jusqu'à son expiration, soit 5 minutes au plus.
- Sans jeton, seules trois routes restent accessibles : la configuration d'authentification, l'annuaire du coordinateur et le dépôt d'un dossier d'adhésion. Ce dépôt est authentifié par la signature du compte candidat.

**Mode local (sans Keycloak).** Avec `$env:CTI_AUTH="local"` avant de lancer les agents, chaque agent gère ses propres comptes, et le dashboard affiche un formulaire identifiant / mot de passe :
- `python -m ctiagent user add|list|remove --role <organisation> ...` ;
- `python -m ctiagent demo-users` (identifiants dans `agent\data\demo-credentials-local.txt`).

### Un dashboard par organisation

En déploiement, chaque organisation utilise son propre dashboard, lié à son seul agent, sans sélecteur d'organisation :

```powershell
cd dashboard
$env:VITE_AGENT_PORT=8102; npx vite --port 5174   # dashboard de l'Hôpital : http://127.0.0.1:5174
```

Sans `VITE_AGENT_PORT`, le dashboard est en **mode démo** :
- avant la connexion, un sélecteur permet de choisir une organisation ;
- après la connexion Keycloak, le dashboard passe automatiquement sur l'organisation du compte connecté. Pour changer d'organisation, il faut se déconnecter puis se connecter avec un autre compte.

## Adhésion d'une organisation

Le parcours suit le cahier des charges : demande, vérification par le coordinateur, admission, configuration, test puis activation.

1. **Demande.** L'organisation lance :

   ```powershell
   cd agent
   .venv\Scripts\python -m ctiagent join --role acme --name "Acme Énergie" --contact soc@acme.example --port 8106
   ```

   - La commande crée le compte et la clé de chiffrement dans `agent\data\acme\` (hors dépôt).
   - Elle inscrit sur la chaîne un identifiant opaque, l'empreinte SHA-256 du dossier et la clé publique de chiffrement. Le nom et le contact n'y figurent pas.
   - Elle envoie le dossier signé par le compte de l'organisation à l'agent du coordinateur.
2. **Vérification.** L'agent du coordinateur accepte le dossier seulement si :
   - la signature vient bien du compte qui a fait la demande ;
   - l'empreinte et l'identifiant correspondent à la demande enregistrée sur la chaîne.
3. **Décision.** Dans le dashboard, sélectionnez « Coordinateur », connectez-vous avec un utilisateur du coordinateur, puis ouvrez l'onglet **Adhésions**. Seul un profil responsable peut décider.
   - Le coordinateur admet l'organisation en choisissant ses rôles (contributeur, relecteur, consommateur), ou refuse la demande avec un motif.
   - Il peut ensuite suspendre ou réactiver un membre.
   - Chaque décision est un événement public sur la chaîne, accompagné de l'empreinte du motif. Le motif lui-même reste dans le journal du coordinateur (`agent\data\admin\decisions.jsonl`).
   - Une organisation refusée peut déposer une nouvelle demande.
4. **Activation.** Relancez `serve-all` (ou `ctiagent serve --role acme`). L'organisation apparaît dans le sélecteur du dashboard et peut publier selon ses rôles.

L'annuaire du coordinateur (`GET /directory`) donne le nom des membres admis aux autres agents et au dashboard. Il ne diffuse ni les contacts ni les demandes en cours.

Devenir membre ne donne pas le rôle de validateur QBFT. Ajouter un validateur reste une décision de gouvernance distincte (vote `qbft_proposeValidatorVote` des validateurs existants).

## Fonctionnement

1. **Publication** : l'agent du producteur importe des IoC (saisie, flux abuse.ch ou événement MISP).
   - Il retire les IP et domaines internes et les doublons, puis produit un bundle STIX 2.1.
   - Il chiffre le bundle en AES-256-GCM et le dépose sur IPFS.
   - Il appelle `CTIRegistry.submitIntel` avec seulement le CID, le SHA-256 du paquet chiffré, une empreinte HMAC de déduplication, le niveau TLP et le type.
2. **Relecture** : `ValidationManager` tire au sort 3 relecteurs parmi les membres, pondérés par leur réputation.
   - L'agent du producteur leur remet la clé dans une enveloppe ECIES (`AccessManager.deliverKey`).
3. **Décision** : il faut au moins 2/3 de votes favorables parmi les votes exprimés.
   - Le statut affiché est « validé par les pairs » : il ne prouve pas qu'un indicateur est réellement malveillant.
4. **Réputation** : `R = 0,8·R + 0,2·résultat`, mise à jour pour le producteur et pour chaque relecteur (aligné, dissident ou absent).
5. **Récompense** : `100 CTI × (0,5·qualité + 0,25·fraîcheur + 0,25·unicité)` pour le producteur, et 10 CTI par relecteur aligné.
6. **Consultation** :
   - GREEN : accès gratuit pour tout membre ;
   - AMBER : 5 CTI versés au producteur ;
   - RED : sur autorisation explicite du producteur ;
   - CLEAR : clé publiée.

   Le consommateur vérifie l'empreinte **avant** de déchiffrer, puis exporte en STIX, en liste CDB Wazuh ou en texte, ou importe dans MISP.

## Tests

| Suite | Commande | Résultat |
|---|---|---|
| Contrats (Hardhat) | `cd contracts; npx hardhat test` | 31 tests |
| Couverture des contrats | `npx hardhat coverage` | 92,9 % des lignes, 65 % des branches |
| Agent, tests unitaires | `cd agent; .venv\Scripts\python -m pytest tests\test_unit.py` | 11 tests |
| Agent, bout en bout sur Besu + IPFS (+ Keycloak) | `.venv\Scripts\python -m pytest tests\test_integration.py` | 7 tests (ignorés si le réseau est arrêté) |
| Parcours d'adhésion | manuel, voir ci-dessous | |

Les tests de bout en bout vérifient :
- l'anonymisation ;
- l'absence de contenu lisible sur IPFS ;
- la relecture et le vote dissident minoritaire ;
- l'accès AMBER payant ;
- le refus d'un paquet altéré et d'un doublon ;
- le rejet d'un faux IoC avec baisse de réputation ;
- l'API en mode local : refus sans session, permissions de chaque profil, décisions d'adhésion réservées au responsable du coordinateur, jeton inutilisable après déconnexion ;
- l'API avec Keycloak : jeton valide accepté, profil appliqué, compte d'une autre organisation refusé, jeton falsifié ou absent refusé.

Parcours d'adhésion vérifié à la main sur Besu :
- une organisation inscrite avec `join` mais pas encore admise ne peut pas publier (`NotAuthorized`) ;
- un dossier modifié ou signé par un autre compte est refusé ;
- un agent autre que le coordinateur ne peut pas décider (HTTP 403) ;
- un refus exige un motif ;
- une organisation refusée peut redemander, puis être admise et publier.

## Simulation d'empoisonnement

```powershell
cd contracts; npx hardhat run scripts/simulate-poisoning.js
```

Le script fait tourner les **vrais contrats** sur le réseau Hardhat en mémoire, sans Besu.

- **Consortium :** 30 organisations.
- **Volume :** 600 publications par scénario.
- **Relecteurs honnêtes :** ils se trompent dans 5 % des cas.
- **Coalition malveillante :** 0 %, 20 % ou 33 % des membres, avec deux stratégies :
  - **naïve** : publie toujours du faux, approuve le faux de la coalition et rejette le vrai des honnêtes ;
  - **camouflée** : publie 50 % de vrai et vote honnêtement, sauf pour protéger le faux de la coalition.

Résultats bruts dans `results/simulation.json`. L'évolution de la réputation est dans `results/simulation-reputation.csv`. Les chiffres ci-dessous viennent de la graine 42.

| Scénario | Faux acceptés (1er / 2e / 3e tiers) | Sans réputation (théorique) | Vrais rejetés à tort | Sièges de relecture tenus par la coalition (1er → 3e tiers) | Réputation finale honnêtes / coalition |
|---|---|---|---|---|---|
| Aucun malveillant | – | – | 0,5 % | 0 % | 97,8 % / – |
| Naïve, 20 % | 4,0 % (8,9 / 0 / 2,9) | 6,8 % | 3,6 % | 9 % → 1,5 % | 95,1 % / 2,2 % |
| Naïve, 33 % | 7,5 % (15,9 / 7,0 / 0) | 22,0 % | 8,3 % | 18,7 % → 2,8 % | 94,8 % / 2,0 % |
| Camouflée, 20 % | 14,3 % (8,0 / 26,3 / 8,3) | 6,8 % | 0,7 % | 18,3 % → 19,7 % | 97,8 % / 87,2 % |
| Camouflée, 33 % | 18,9 % (14,7 / 24,2 / 18,2) | 22,0 % | 0,4 % | 33,5 % → 26,3 % | 90,4 % / 79,4 % |

La colonne « sans réputation » donne la probabilité qu'un faux obtienne au moins 2 complices sur 3 relecteurs tirés uniformément (loi hypergéométrique).

**Lecture des résultats**

- **Contre un attaquant naïf, la réputation fonctionne.**
  - La réputation de la coalition s'effondre à environ 2 % et elle ne tient presque plus de sièges de relecture.
  - À 33 % de malveillants, le taux de faux acceptés tombe à 0 sur le dernier tiers, contre 22 % attendus sans réputation.
  - Le prix à payer est au début : avant que la réputation ne se dégrade, la coalition fait rejeter à tort 8 % des publications honnêtes.
- **Contre un attaquant camouflé, la réputation ne protège presque pas.**
  - En publiant du vrai, la coalition garde une réputation élevée (79 à 87 %) et donc ses sièges de relecture.
  - Le taux de faux acceptés reste proche de celui d'un tirage sans réputation.
  - Les campagnes sont courtes : quelques dizaines de faux par scénario. D'une graine à l'autre, le taux varie de plusieurs points : 8,6 % et 23,6 % avec la graine 7.
  - C'est la principale limite de ce mécanisme.

## Mesures de performance

### Gas par opération

```powershell
cd contracts; npx hardhat run scripts/measure-gas.js
```

Résultats dans `results/gas.json`. Le prix du gas est nul sur le consortium : ces chiffres mesurent la charge de calcul et de stockage, pas un coût.

| Opération | Gas |
|---|---|
| `requestMembership` / `approve` | 205 176 / 106 188 |
| `submitIntel` (5 membres, tirage de 3 relecteurs) | 716 983 |
| `deliverKey` (enveloppe ECIES de 125 octets) | 153 292 |
| `vote` | 59 724 |
| `vote` final (clôture, réputation de 4 comptes, récompenses) | 386 984 |
| `finalize` après échéance sans vote | 96 456 |
| `requestAccess` AMBER (paiement de 5 CTI) | 113 302 |
| `publishClearKey` / `revoke` | 83 210 / 32 815 |
| Déploiement des 6 contrats | 7 888 851 |

Le coût de `submitIntel` croît linéairement avec la taille du consortium, car le tirage parcourt tous les relecteurs :

| Membres | 5 | 10 | 20 | 40 |
|---|---|---|---|---|
| Gas moyen | 682 581 | 754 886 | 884 340 | 1 116 370 |

Cela fait environ 12 000 à 14 000 gas par membre supplémentaire. Avec le plafond de 100 membres, une publication coûterait environ 1,9 million de gas.

### Débit et latence sur Besu

```powershell
cd contracts; npx hardhat run scripts/benchmark-besu.js --network besu
```

Le script déploie sa propre instance des contrats, sans toucher à la démo. Il envoie des publications (`submitIntel`) signées à l'avance, à rythme fixe, réparties sur les 4 nœuds. Les métriques reprennent celles de Hyperledger Caliper, sans utiliser l'outil lui-même. Résultats dans `results/besu-benchmark.json`.

Conditions : 4 validateurs QBFT dans Docker sur un seul PC Windows, un bloc toutes les 2 s, 15 s d'envoi par palier.

| Envoyé | Confirmé | Succès | Latence moyenne | p95 | Max |
|---|---|---|---|---|---|
| 5 tx/s | 4,6 tx/s | 75/75 | 1,5 s | 2,5 s | 2,5 s |
| 10 tx/s | 9,3 tx/s | 150/150 | 1,7 s | 2,6 s | 2,9 s |
| 20 tx/s | 17,9 tx/s | 300/300 | 2,0 s | 3,0 s | 3,2 s |
| 40 tx/s | 35,7 tx/s | 600/600 | 2,6 s | 3,6 s | 4,0 s |
| 80 tx/s | 31,2 tx/s | 1 200/1 200 | 13,6 s | 26,7 s | 28,1 s |

- Jusqu'à 40 tx/s, le réseau suit la charge et une publication est confirmée en moins de 4 s, soit 1 à 2 blocs.
- Le réseau sature entre 30 et 45 tx/s confirmées selon les passages. Au-delà, les transactions s'accumulent et la latence grimpe, mais aucune n'est perdue.
- Pour un consortium de CTI qui publie quelques renseignements par heure, la marge est très large.
- Lectures (`getIntel`, 20 requêtes simultanées) : 266 lectures par seconde, latence moyenne de 75 ms.

**Attention :** un essai à 160 tx/s a fait planter la machine virtuelle de Docker Desktop. Deux nœuds ont eu leur base corrompue et la chaîne s'est arrêtée, faute de quorum. Ils ont été réparés en vidant leur volume : ils se sont resynchronisés depuis les deux nœuds sains, sans perte de données. Ne pas dépasser 80 tx/s sur un poste de travail.

### Pipeline de l'agent (hors chaîne)

```powershell
cd agent; .venv\Scripts\python bench_pipeline.py
```

Médiane sur 5 répétitions. Résultats dans `results/agent-pipeline.json`.

| IoC | Paquet chiffré | Bundle STIX | Anonymisation | AES-GCM + SHA-256 | Dépôt IPFS | Lecture IPFS | Vérif. + déchiffrement | ECIES (enveloppe + ouverture) | Total |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 7,6 Ko | 24 ms | 0,2 ms | 0,1 ms | 45 ms | 7 ms | 0,2 ms | 4,5 ms | 81 ms |
| 100 | 68 Ko | 212 ms | 1,2 ms | 0,3 ms | 62 ms | 8 ms | 0,3 ms | 4,6 ms | 289 ms |
| 1 000 | 672 Ko | 2,1 s | 15 ms | 2,1 ms | 119 ms | 23 ms | 2,2 ms | 4,3 ms | 2,2 s |
| 5 000 | 3,4 Mo | 10,5 s | 75 ms | 14 ms | 166 ms | 108 ms | 14 ms | 4,8 ms | 10,9 s |

- La cryptographie est négligeable : moins de 15 ms, même pour 5 000 IoC.
- Le poste dominant est la construction du bundle STIX par la bibliothèque `stix2`, qui valide chaque objet (environ 2 ms par IoC).
- Une publication de taille courante (10 à 100 IoC) prend donc moins de 0,3 s côté agent, plus 1,5 à 2 s de confirmation sur la chaîne.
- Cette mesure a révélé un défaut, corrigé depuis : le client IPFS recréait une connexion HTTP à chaque appel, ce qui coûtait environ 0,9 s par dépôt et par lecture.

## Choix et écarts par rapport à la présentation du projet

- **Signature des transactions par l'agent, pas par MetaMask.** Les clés de l'organisation (transaction, chiffrement, clés des paquets) restent dans l'agent local. Le dashboard lit la chaîne directement avec ethers.js pour la vue consortium et le journal d'audit.
- **ECIES implémenté avec `cryptography`** (ECDH secp256k1 + HKDF-SHA256 + AES-GCM), car `eciespy` ne s'installe pas sous Python 3.14.
- **Quorum exprimé en fraction exacte (2/3).** Une valeur en points de base (6 667) rejetait à tort un vote 2 pour / 1 contre ; ce bug a été détecté par le test de bout en bout.
- **Un seul nœud IPFS privé** partagé, pour le laboratoire.

## Limites connues

- Le tirage des relecteurs utilise un aléa dérivé du bloc précédent, qu'un validateur de blocs peut influencer.
- L'agent du producteur doit être en ligne pour remettre les clés.
- Une copie déjà déchiffrée ne peut pas être reprise après révocation.
- Keycloak tourne en mode développement (`start-dev`, base H2 dans un volume Docker, HTTP). En production : mode `start`, base PostgreSQL, HTTPS, double facteur, et fédération avec l'annuaire de chaque organisation.
- Le client `cti-cli` (mot de passe direct) ne sert qu'aux tests du laboratoire. Il faut le désactiver en production.
- Les échanges avec les agents passent en HTTP non chiffré : c'est acceptable seulement parce qu'ils écoutent sur 127.0.0.1. Un déploiement réel demande du HTTPS.
- Le coordinateur est un point de décision unique. Le vote collectif des membres sur une admission n'est pas implémenté.
- Les comptes de démonstration et leurs clés privées sont dans `network/accounts.json`. Ce sont des clés de laboratoire, à ne jamais réutiliser.
- Le consortium tourne sur une seule machine : l'indépendance réelle des opérateurs n'est pas démontrée.
- L'import et l'export MISP sont codés mais n'ont pas été testés contre une instance MISP réelle.
- L'import URLhaus a été testé jusqu'au refus d'une clé invalide par abuse.ch, mais pas avec une vraie Auth-Key.
- Non implémentés pour l'instant :
  - les bonus (ZKP, confidentialité différentielle, apprentissage fédéré).
- Les mesures de débit n'utilisent pas Hyperledger Caliper : un banc maison mesure les mêmes indicateurs.
- La réputation ne protège pas contre une coalition qui publie aussi du vrai pour garder sa réputation (voir la simulation).
