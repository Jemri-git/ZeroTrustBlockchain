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
                    4 nœuds Hyperledger Besu (QBFT)  +  4 nœuds IPFS privés (paquets chiffrés)
```

## Arborescence

| Dossier | Contenu |
|---|---|
| `contracts/` | Contrats Solidity, tests Hardhat, script de déploiement |
| `network/` | Génération et `docker-compose` du réseau Besu QBFT + IPFS ; `network/misp/` : deux instances MISP facultatives ; `network/blockscout/` : explorateur de blocs facultatif |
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
#    mot de passe admin Keycloak ; puis Besu, IPFS et Keycloak (http://127.0.0.1:8080),
#    et enfin la liaison des 4 nœuds IPFS entre eux
agent\.venv\Scripts\python network\setup_network.py
docker compose -f network\docker-compose.yml up -d
agent\.venv\Scripts\python network\ipfs_peering.py

# 3. Contrats : tests puis déploiement sur Besu (relecture de 5 min et vote d'adhésion de 15 min en démo)
cd contracts; npm install; npx hardhat test
$env:REVIEW_WINDOW_SECONDS=300; $env:MEMBER_VOTE_SECONDS=900; npx hardhat run scripts/deploy.js --network besu; cd ..

# 4. Adhésion des 5 organisations de démonstration, puis lancement des agents :
#    coordinateur (8100), organisations (8101 à 8105), organisations inscrites et service d'inscription (8099)
cd agent
.venv\Scripts\python -m ctiagent onboard
.venv\Scripts\python ..\network\setup_keycloak.py demo-users   # utilisateurs Keycloak de démo
.venv\Scripts\python -m ctiagent serve-all

# 5. Dashboard (autre terminal) : http://127.0.0.1:5173
cd dashboard; npm install; npm run dev
```

### MISP (facultatif)

Deux instances MISP indépendantes, une pour la Banque et une pour l'Hôpital. Les autres organisations n'en ont pas : leurs boutons MISP sont masqués.

```powershell
agent\.venv\Scripts\python network\misp\setup_misp.py
```

Le premier lancement télécharge environ 900 Mo, puis initialise les deux instances l'une après l'autre (10 à 15 min chacune). Relancez ensuite les agents.

| Organisation | Adresse | Compte administrateur | Mot de passe (dans `network\misp\.env`) |
|---|---|---|---|
| Banque | http://127.0.0.1:8091 | `admin@banque.example` | `MISP_BANK_ADMIN_PASSWORD` |
| Hôpital | http://127.0.0.1:8092 | `admin@hopital.example` | `MISP_HOSPITAL_ADMIN_PASSWORD` |

- **Publier depuis MISP** : dans l'onglet Publier, saisir l'identifiant de l'événement, puis « Importer de MISP ». Le titre, les indicateurs et le TLP sont repris ; l'utilisateur vérifie avant de publier.
- **Recevoir dans MISP** : ouvrir un renseignement, puis « Importer dans MISP ».
- **Arrêter MISP**, par exemple pour libérer de la mémoire, sans perdre les données : `docker compose -f network\misp\docker-compose.yml stop`.

Pour repartir de zéro :
1. `docker compose -f network\docker-compose.yml down -v`
2. `python network\setup_network.py --force`
3. Supprimer `agent\data`.
4. Reprendre à l'étape 3.

### Explorateur de blocs Blockscout (facultatif)

Blockscout affiche les blocs, leur validateur, les transactions et les fonctions appelées sur nos contrats : http://127.0.0.1:8095. À installer après le déploiement des contrats :

```powershell
agent\.venv\Scripts\python network\blockscout\setup_blockscout.py
```

- Le script crée les mots de passe (`network\blockscout\.env`, hors dépôt), démarre les conteneurs, attend l'indexation et fait reconnaître les six contrats. Il peut être relancé sans risque.
- Il lit la blockchain par le nœud de la Banque et n'envoie aucune transaction. Prévoir environ 1 Go de mémoire.
- Il n'affiche ni les appels internes entre contrats (l'API TRACE de Besu n'est pas activée), ni le contenu des renseignements, qui sont chiffrés hors chaîne.
- Publicités et services en ligne de Blockscout sont désactivés. L'interface charge ses polices depuis Google Fonts, et le compilateur Solidity est téléchargé à l'installation.
- Arrêter : `docker compose -f network\blockscout\docker-compose.yml stop`. Si le réseau est régénéré, supprimer aussi les données de l'explorateur avec `down -v` avant de relancer le script.

### Coffre à clés Vault (facultatif)

Sans coffre, les clés des organisations sont dans des fichiers non chiffrés. [HashiCorp Vault](https://developer.hashicorp.com/vault/docs) les garde chiffrées, avec un accès par organisation et un journal des accès. Agents arrêtés, depuis la racine du projet :

```powershell
agent\.venv\Scripts\python network\vault\setup_vault.py installer   # démarre le coffre et y copie les clés
agent\.venv\Scripts\python network\vault\setup_vault.py secours     # affiche la clé de déverrouillage, à noter hors du PC
```

**Après chaque redémarrage de Docker**, le coffre est verrouillé. À lancer avant `serve-all` :

```powershell
agent\.venv\Scripts\python network\vault\setup_vault.py ouvrir
```

- Le coffre contient la clé du compte blockchain, la clé de chiffrement, les clés des renseignements publiés, la clé commune et la clé d'API MISP de chaque organisation. Une organisation ne peut pas lire l'espace d'une autre.
- Une organisation inscrite après l'installation a ses clés directement dans le coffre, jamais dans un fichier.
- Si le coffre est verrouillé ou arrêté, les agents refusent de démarrer : ils ne reviennent pas aux fichiers.
- Les fichiers d'origine ne sont pas supprimés par l'installation : tant qu'ils existent, ils restent lisibles en clair.
- Si vous les retirez, gardez `accounts.json` et `account.json` sans leur champ `privateKey` : les agents y lisent les noms et les adresses. Le redéploiement des contrats sur Besu a besoin de ces clés dans `accounts.json`.
- La clé de déverrouillage, le jeton d'administration (`network/vault/keys.json`) et les accès des agents (`agent/data/<role>/vault.json`) sont chiffrés par Windows (DPAPI) pour ce compte Windows. Un programme lancé par ce même compte peut donc encore les utiliser.
- Pendant son travail, l'agent a la clé en mémoire. Le service d'inscription peut créer des accès aux organisations inscrites, mais pas aux fondateurs.
- Ne lancez pas `docker compose down -v` dans `network/vault` : le volume contient les clés.
- Restent dans des fichiers : les clés des validateurs (`network/nodes/`), `swarm.key` et les mots de passe de `network/.env` et `network/misp/.env`, lus directement par les conteneurs.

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
| analyste | + publier, importer depuis MISP, relire et voter, exporter vers MISP |
| responsable | + engager l'organisation : payer un accès en tokens CTI, retirer une publication ; voter sur les adhésions ; choisir les nœuds et répondre aux demandes d'hébergement ; sur l'agent du coordinateur, donner un avis sur les demandes et suspendre un membre |

```powershell
agent\.venv\Scripts\python network\setup_keycloak.py demo-users                # lecteur / analyste / responsable de chaque organisation
agent\.venv\Scripts\python network\setup_keycloak.py add-user --org bank --login alice --profile analyste
agent\.venv\Scripts\python network\setup_keycloak.py remove-user --login alice
```

- `demo-users` crée les comptes `<organisation>.lecteur`, `<organisation>.analyste` et `<organisation>.responsable` (par exemple `bank.analyste`, `admin.responsable` pour le coordinateur). Leurs mots de passe aléatoires sont dans `agent\data\demo-credentials.txt`, hors dépôt et réservé au laboratoire.
- Le formulaire d'adhésion crée le premier compte (responsable) de la nouvelle organisation. Pour en ajouter d'autres, ou après une adhésion avec `join`, `add-user --org <identifiant>` crée les utilisateurs de la nouvelle organisation.
- La console d'administration est sur http://127.0.0.1:8080/admin. Le compte `admin` a son mot de passe dans `network\.env`. On peut aussi y gérer les utilisateurs : attribut `cti_org` et rôle de realm.
- Le realm impose des mots de passe d'au moins 10 caractères. Après 5 échecs, l'identifiant est bloqué temporairement.
- Un jeton d'accès dure 5 minutes et le dashboard le renouvelle tout seul. La session Keycloak dure 8 heures au plus, et 30 minutes sans activité.
- Désactiver un utilisateur dans Keycloak bloque son renouvellement. Son jeton en cours reste valable jusqu'à son expiration, soit 5 minutes au plus.
- Sans jeton, seules restent accessibles la configuration d'authentification, l'annuaire du coordinateur, le dépôt d'un dossier d'adhésion et les échanges entre agents (votes, kit, nœuds, hébergement), signés par le compte d'un membre actif. Le dépôt d'un dossier est authentifié par la signature du compte candidat.

**Mode local (sans Keycloak).** Avec `$env:CTI_AUTH="local"` avant de lancer les agents, chaque agent gère ses propres comptes, et le dashboard affiche un formulaire identifiant / mot de passe. Dans ce mode, il doit être lié à un agent avec `VITE_AGENT_PORT` :
- `python -m ctiagent user add|list|remove --role <organisation> ...` ;
- `python -m ctiagent demo-users` (identifiants dans `agent\data\demo-credentials-local.txt`).

### Un dashboard par organisation

En déploiement, chaque organisation utilise son propre dashboard, lié à son seul agent :

```powershell
cd dashboard
$env:VITE_AGENT_PORT=8102; npx vite --port 5174   # dashboard de l'Hôpital : http://127.0.0.1:5174
```

Sans `VITE_AGENT_PORT`, une seule adresse sert tout le consortium (http://127.0.0.1:5173). Il n'y a pas de liste d'organisations : après la connexion Keycloak, le dashboard ouvre l'espace de l'organisation du compte (attribut `cti_org` du jeton). Pour changer d'organisation, il faut se déconnecter puis se connecter avec un autre compte.

## Adhésion d'une organisation

Le parcours suit le cahier des charges : demande, vérification par le coordinateur, admission par un vote des membres, configuration, test puis activation.

1. **Demande.** Sur la page de connexion du dashboard, l'organisation clique sur **Rejoindre le consortium**, puis indique son nom, un email de contact, un identifiant et un mot de passe.
   - Le service d'inscription (port 8099, lancé par `serve-all`) crée son compte, envoie la demande et démarre son agent. Elle peut se connecter aussitôt pour suivre la décision.
   - Ce service n'écoute que sur 127.0.0.1 et accepte au plus 5 demandes par 10 minutes. Il représente, en laboratoire, le poste de l'organisation candidate : en déploiement réel, chaque organisation le ferait tourner chez elle.

   La même demande peut se faire en ligne de commande :

   ```powershell
   cd agent
   .venv\Scripts\python -m ctiagent join --role acme --name "Acme Énergie" --contact soc@acme.example --port 8106
   ```

   - Dans les deux cas, le compte et la clé de chiffrement sont créés dans `agent\data\<organisation>\` (hors dépôt).
   - La demande inscrit sur la chaîne un identifiant opaque, l'empreinte SHA-256 du dossier et la clé publique de chiffrement. Le nom et le contact n'y figurent pas.
   - Le dossier est envoyé, signé par le compte de l'organisation, à l'agent du coordinateur.
2. **Vérification.** L'agent du coordinateur accepte le dossier seulement si :
   - la signature vient bien du compte qui a fait la demande ;
   - l'empreinte et l'identifiant correspondent à la demande enregistrée sur la chaîne.
3. **Avis du coordinateur.** Connecté avec un compte responsable du coordinateur, dans l'onglet **Adhésions** :
   - avis favorable : il choisit les rôles proposés (contributeur, relecteur, consommateur) et ouvre le vote des membres ;
   - avis défavorable : il refuse la demande avec un motif, sans vote.
4. **Vote des membres.** Dans l'onglet **Adhésions** de son organisation, un responsable vote pour ou contre.
   - Il faut **2/3 des membres actifs** (arrondis au supérieur, jamais moins de 2), et non 2/3 des votes exprimés : 4 voix sur 5 membres.
   - Le contrat admet l'organisation dès que la majorité est atteinte, et la refuse dès qu'elle est hors d'atteinte ou à l'échéance.
   - Les membres voient le nom de la candidate et l'avis du coordinateur, pas son contact.
   - Une organisation refusée peut déposer une nouvelle demande.
5. **Nœuds.** Le consortium n'installe pas les nœuds d'une organisation. Une fois admise, un responsable ouvre l'onglet **Mon nœud** et choisit :
   - **Mes propres nœuds.** Il télécharge le kit de connexion (`genesis.json`, `swarm.key`, `docker-compose.yml`, instructions), lance lui-même `docker compose up -d`, puis indique l'adresse de ses nœuds Besu et IPFS. Si ses nœuds sont déjà reliés au consortium, le kit est inutile.
   - **Nœud d'un membre.** Il choisit un membre qui a ses propres nœuds. Un responsable de ce membre accepte ou refuse dans son onglet **Mon nœud**.
6. **Vérification et activation.** L'agent contrôle les nœuds (voir ci-dessous), puis bascule dessus sans redémarrage. Avant cela, il refuse de publier et de demander un accès. Après une demande par `join`, relancez `serve-all` (ou `ctiagent serve --role acme`) pour démarrer l'agent.

### Organisation sur une autre machine (Tailscale)

Les deux machines doivent être dans le même réseau Tailscale. L'une héberge le consortium, l'autre une nouvelle organisation avec son agent, ses clés et ses nœuds.

**Machine du consortium** (PowerShell, à la racine du projet) :

```powershell
docker compose -f network\docker-compose.yml up -d
agent\.venv\Scripts\python network\vpn.py ouvrir    # « fermer » pour retirer les partages
cd agent; .venv\Scripts\python -m ctiagent serve-all
```

**Machine de l'organisation**, après avoir cloné le projet et installé les dépendances :

```powershell
cd agent
.venv\Scripts\python -m ctiagent connect --to 100.x.y.z    # adresse Tailscale du consortium
.venv\Scripts\python -m ctiagent serve-all
```

Puis, dans un autre terminal, `cd dashboard; npm run dev`, et **Rejoindre le consortium** sur http://127.0.0.1:5173.

- Seuls neuf ports sont partagés : la passerelle (8098) et les liaisons entre nœuds (Besu 30303 à 30333, IPFS 4001 à 4031). La passerelle refuse les routes d'administration, la connexion des utilisateurs et les méthodes Besu sensibles.
- La clé privée de l'organisation est créée sur sa machine et n'en sort pas. Ne copiez jamais `network/accounts.json` ni `network/.env`.
- Les utilisateurs de cette organisation sont gérés par son agent (mode local), et non par le Keycloak du consortium.
- Le kit contient les adresses Tailscale des nœuds du consortium. La clé commune (`consortium.key`) est remise à l'organisation admise, à sa première publication.
- L'hébergement par un membre n'est pas possible d'une machine à l'autre : il faut ses propres nœuds.
- Les horloges doivent être à l'heure : une demande signée expire après 2 minutes.

### Vérification des nœuds

| Contrôle | Besu | IPFS |
|---|---|---|
| Connectivité | nœud joignable, relié à d'autres nœuds | nœud joignable, relié au consortium |
| Configuration | même bloc d'origine, contrats présents | réseau privé (`swarm.key`), échange d'un fichier d'essai |
| Synchronisation | 5 blocs de retard au plus, même empreinte de bloc | - |
| Identité | identifiant du nœud, pas déjà associé à une autre organisation | signature faite avec la clé du nœud |

- L'association est signée avec le compte de l'organisation et enregistrée par le coordinateur, qui refuse un nœud déjà associé à un autre membre.
- Pour IPFS, la signature prouve que l'organisation contrôle le nœud. Besu n'offre pas d'équivalent : le contrôle repose sur l'accès à son API d'administration, limitée à 127.0.0.1 dans le kit.
- Le nœud Besu associé **n'est pas validateur** : il copie la chaîne et transmet les transactions. Devenir validateur est une autre décision, prise par plus de la moitié des validateurs (`qbft_proposeValidatorVote`), hors de l'application.
- Le blocage avant association est fait par l'agent, pas par les contrats.
- Un nœud Besu de plus occupe 600 Mo à 1 Go de mémoire pendant la copie de la chaîne.

**Suspension.** Le coordinateur peut suspendre un membre immédiatement, avec un motif. Les autres membres votent ensuite pour confirmer, avec la même majorité. Sans confirmation à l'échéance, la suspension est levée. Un membre dont la suspension n'est pas confirmée compte toujours dans la majorité : le coordinateur ne peut pas abaisser le seuil d'un vote en suspendant des membres.

**Membres fondateurs.** Au démarrage, il n'y a personne pour voter : le coordinateur admet seul les 5 premières organisations (`FOUNDER_LIMIT`). Ce quota est fixé au déploiement et ne se recharge pas.

**Durée d'un vote.** Elle est fixée au déploiement : 7 jours par défaut, 15 minutes en démo (`MEMBER_VOTE_SECONDS=900`). L'agent du coordinateur clôt les votes arrivés à échéance ; s'il est arrêté, les agents des membres le font 30 secondes plus tard.

Chaque avis, vote et résultat est un événement public sur la chaîne. Le texte des motifs reste dans le journal du coordinateur (`agent\data\admin\decisions.jsonl`), seule son empreinte est publiée.

L'annuaire du coordinateur (`GET /directory`) donne le nom des membres admis aux autres agents et au dashboard. Il ne diffuse ni les contacts ni les demandes en cours. Le nom des candidates soumises au vote est réservé aux membres actifs, dont l'agent signe sa requête (`POST /organizations/votes`).

Devenir membre ne donne pas le rôle de validateur QBFT. Ajouter un validateur reste une décision de gouvernance distincte (vote `qbft_proposeValidatorVote` des validateurs existants).

## Fonctionnement

1. **Publication** : l'agent du producteur importe des IoC (saisie ou événement MISP).
   - Il retire les IP et domaines internes et les doublons, puis produit un bundle STIX 2.1.
   - Il chiffre le bundle en AES-256-GCM et le dépose sur le nœud IPFS de son organisation.
   - Il appelle `CTIRegistry.submitIntel` avec seulement le CID, le SHA-256 du paquet chiffré, une empreinte HMAC de déduplication, le niveau TLP et le type.
2. **Relecture** : `ValidationManager` tire au sort 3 relecteurs parmi les membres, pondérés par leur réputation.
   - L'agent du producteur leur remet la clé dans une enveloppe ECIES (`AccessManager.deliverKey`).
3. **Décision** : le quorum porte sur les relecteurs **désignés**, pas sur les votes exprimés.
   - **Validé** : au moins 2 votes favorables sur 3 (2/3 des relecteurs désignés, jamais moins de 2). Un seul vote favorable ne valide donc jamais un renseignement.
   - **Rejeté** : assez de votes défavorables pour que ce quorum soit hors d'atteinte (2 contre sur 3).
   - **Non concluant** : ni l'un ni l'autre à l'échéance, par exemple 1 seul vote ou 1 pour et 1 contre. Le producteur n'est ni récompensé ni pénalisé, les relecteurs absents perdent de la réputation, et le renseignement peut être republié.
   - Une publication exige au moins 2 relecteurs possibles.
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
| Contrats (Hardhat) | `cd contracts; npx hardhat test` | 48 tests |
| Couverture des contrats | `npx hardhat coverage` | 94,7 % des lignes, 73 % des branches |
| Agent, tests unitaires | `cd agent; .venv\Scripts\python -m pytest tests\test_unit.py` | 23 tests |
| Agent, bout en bout sur Besu + IPFS (+ Keycloak) | `.venv\Scripts\python -m pytest tests\test_integration.py` | 9 tests (ignorés si le réseau est arrêté) |
| Parcours d'adhésion | manuel, voir ci-dessous | |

Les tests de bout en bout vérifient :
- l'anonymisation ;
- l'absence de contenu lisible sur IPFS ;
- la réplication : un paquet vérifié par les relecteurs est épinglé sur au moins 3 nœuds IPFS ;
- le parcours MISP Banque → CTI-Chain → MISP Hôpital : TLP et origine conservés, pas de doublon, pas de republication (ignoré si MISP est arrêté) ;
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

Vote des membres vérifié sur Besu, avec des contrats séparés :
- l'admission à la 4e voix sur 5, puis le versement de la dotation de 50 CTI ;
- le refus du vote d'un lecteur (HTTP 403) et d'une candidate sur son propre cas (`NotEligible`) ;
- la levée d'une suspension non confirmée, close par un agent membre alors que le coordinateur est arrêté.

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

Dans la simulation, les trois relecteurs votent toujours : le quorum sur les relecteurs désignés y donne donc les mêmes décisions que l'ancienne règle.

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
| `requestMembership` / `approve` (fondateur) | 249 700 / 131 032 |
| `openAdmissionVote` (5 membres) | 109 108 |
| `voteOnMember` / dernier vote avec admission | 57 836 / 119 774 |
| `submitIntel` (5 membres, tirage de 3 relecteurs) | 724 147 |
| `deliverKey` (enveloppe ECIES de 125 octets) | 153 316 |
| `vote` | 59 724 |
| `vote` final (clôture, réputation de 4 comptes, récompenses) | 387 244 |
| `finalize` après échéance sans vote (non concluant) | 108 802 |
| `requestAccess` AMBER (paiement de 5 CTI) | 113 215 |
| `publishClearKey` / `revoke` | 83 143 / 32 837 |
| Déploiement des 6 contrats | 8 857 107 |

Le coût de `submitIntel` croît linéairement avec la taille du consortium, car le tirage parcourt tous les relecteurs :

| Membres | 5 | 10 | 20 | 40 |
|---|---|---|---|---|
| Gas moyen | 682 402 | 751 693 | 880 231 | 1 114 060 |

Cela fait environ 12 000 à 14 000 gas par membre supplémentaire. Avec le plafond de 100 membres, une publication coûterait environ 1,8 million de gas.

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
- **MISP reste l'outil local de chaque organisation.** Les deux instances ne se synchronisent pas entre elles : les renseignements passent par CTI-Chain.
  - Import depuis MISP : seuls les attributs `to_ids` sont repris. Un événement ou un attribut limité à l'organisation n'est jamais partagé. Le TLP proposé est le plus restrictif de ceux trouvés.
  - Import vers MISP : l'événement porte le TLP, l'étiquette `cti-chain` et un attribut d'origine (numéro, producteur, registre, empreinte). Il reste limité à l'organisation, donc il ne repart pas vers le consortium.
  - L'UUID de l'événement est calculé à partir du registre et du numéro du renseignement : un second import retrouve l'événement au lieu de créer un doublon.
  - L'agent utilise un compte MISP dédié, sans droits d'administration. Sa clé d'API est dans `network/misp/agents.json`, hors dépôt, ou dans le coffre.
- **Un nœud IPFS privé par organisation** (Banque 5001, Hôpital 5011, Télécom 5021, CERT 5031), comme pour Besu. Le coordinateur, Mallory et les organisations inscrites avec `join` utilisent celui de la Banque.
  - Les nœuds forment un essaim privé : `swarm.key` commune, aucun pair public, et chacun déclare les trois autres comme pairs permanents (`network/ipfs_peering.py`).
  - Chaque agent épingle sur son nœud les paquets dont il a vérifié l'empreinte. Un paquet lu par ses relecteurs existe donc sur plusieurs nœuds, et reste lisible si le nœud du producteur s'arrête (vérifié en arrêtant `cti-ipfs-bank`).
  - L'API de chaque nœud n'écoute que sur 127.0.0.1 ; les nœuds s'échangent les paquets, toujours chiffrés, par le port 4001 du réseau Docker.

## Limites connues

- Le tirage des relecteurs utilise un aléa dérivé du bloc précédent, qu'un validateur de blocs peut influencer.
- L'agent du producteur doit être en ligne pour remettre les clés. Les paquets, eux, restent disponibles grâce à la réplication IPFS.
- Une copie déjà déchiffrée ne peut pas être reprise après révocation.
- Keycloak tourne en mode développement (`start-dev`, base H2 dans un volume Docker, HTTP). En production : mode `start`, base PostgreSQL, HTTPS, double facteur, et fédération avec l'annuaire de chaque organisation.
- Le client `cti-cli` (mot de passe direct) ne sert qu'aux tests du laboratoire. Il faut le désactiver en production.
- Les échanges avec les agents passent en HTTP non chiffré : c'est acceptable seulement parce qu'ils écoutent sur 127.0.0.1. Un déploiement réel demande du HTTPS.
- Le coordinateur garde un pouvoir de filtrage : il peut refuser une demande sans vote. Il choisit aussi seul les 5 membres fondateurs et règle les paramètres des autres contrats.
- Les comptes de démonstration sont dans `network/accounts.json`, avec leurs clés privées si le coffre n'est pas utilisé. Ce sont des clés de laboratoire, à ne jamais réutiliser.
- Le consortium tourne sur une seule machine : l'indépendance réelle des opérateurs n'est pas démontrée. Une organisation peut rejoindre depuis une autre machine, mais les quatre validateurs restent sur celle du consortium.
- `swarm.key` ferme le réseau IPFS, mais rien ne filtre les nœuds Besu : une liste de nœuds autorisés serait nécessaire en production.
- Un hébergeur ne peut pas encore mettre fin à un hébergement accepté ; l'organisation hébergée peut changer de nœud à tout moment.
- Les deux instances MISP partagent un serveur MariaDB et un serveur Valkey pour tenir sur un PC, et communiquent en HTTP sur 127.0.0.1. En production, chaque organisation a la sienne, en HTTPS.
- Non implémentés pour l'instant :
  - les bonus (ZKP, confidentialité différentielle, apprentissage fédéré).
- Les mesures de débit n'utilisent pas Hyperledger Caliper : un banc maison mesure les mêmes indicateurs.
- La réputation ne protège pas contre une coalition qui publie aussi du vrai pour garder sa réputation (voir la simulation).
