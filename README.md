# GRC Compliance Automation Platform

Plateforme modulaire et conteneurisée de gouvernance, gestion des risques et
conformité (GRC). Elle collecte des preuves techniques, évalue des contrôles de
sécurité, alimente un registre des risques et restitue les résultats dans un
tableau de bord en langage simple. Chaque rapport d'audit est enregistré dans une
blockchain privée partagée entre l'auditeur, le client et le RSSI.

## Fonctionnalités

- **Inventaire dynamique** (`config/inventory.yaml`) : aucun actif obligatoire,
  activation/désactivation, validation stricte, aucun secret accepté en clair.
- **Catalogue de 65 contrôles** (`policies/controls/`) sur 8 types d'actifs :
  Active Directory, pare-feu, SIEM, serveurs Linux et Windows, bases de données,
  comptes cloud, applications web. Chaque contrôle a un objectif, un critère, une
  gravité, une remédiation et des correspondances avec les référentiels.
- **Référentiels** : ISO/IEC 27001:2022, NIST CSF 2.0, lois marocaines 09-08 et
  05-20, HIPAA ; ISO/IEC 27005 pour la méthode d'estimation des risques.
  Applicabilité par catégorie de données (HIPAA = données de santé, 09-08 =
  données personnelles) et par choix de l'organisation.
- **Connecteurs** : `file` (exports de collecteurs en lecture seule) et `web`
  (vérification HTTPS/TLS/en-têtes en direct). Collecteurs fournis pour Linux,
  Windows Server et Active Directory (`collectors/`).
- **Moteur de conformité** : statuts distincts `COMPLIANT`, `NON_COMPLIANT`,
  `NOT_APPLICABLE`, `NOT_EVALUATED`, `ERROR`. Une preuve absente n'est jamais une
  non-conformité ; une erreur de collecte n'arrête pas les autres actifs.
- **Indicateurs** : score pondéré par la gravité, couverture d'évaluation, scores
  par référentiel, domaine et actif ; les non-applicables sont exclus.
- **Registre des risques** : vraisemblance × impact (matrice 5×5), création,
  clôture et réouverture automatiques selon les audits, traitement manuel
  (responsable, échéance, traitement, réévaluation).
- **Historique et rapports** : audits conservés dans PostgreSQL, export CSV/JSON.
- **Rapports certifiés (blockchain)** : trois nœuds Hyperledger Besu (consensus
  QBFT), un par partie. Le rapport complet est déposé et signé par l'auditeur,
  puis lu et signé par le client et le RSSI, chacun avec sa clé et sa copie. La
  page « Rapports certifiés » détecte toute modification faite dans la base.
- **Sécurité** : page de connexion, droits vérifiés par l'API (client en lecture, auditeur et RSSI en modification), journal d'activité,
  conteneurs non-root, montages en lecture seule, dashboard limité à localhost.

## Architecture

```
Dashboard Streamlit ──► API FastAPI ──► Compliance Engine ◄── Catalogue (policies/)
                                         │        ▲
                                         │        └── Inventaire YAML (config/)
                                         ▼
                             Connecteurs (file, web) ──► preuves (config/evidence/)
                                         │
                                         ▼
                             PostgreSQL : audits, résultats, preuves, risques, journal

API ──► nœud auditeur ◄──► nœud client ◄── service client (clé, signature)
              ▲                 ▲
              └──► nœud RSSI ◄──┘◄── service RSSI (clé, signature)
```

| Dossier | Contenu |
|---|---|
| `backend/app/` | API, inventaire, catalogue, évaluateur, connecteurs, moteur, scoring, base |
| `backend/migrations/` | Migrations Alembic (appliquées au démarrage du conteneur) |
| `backend/tests/` | Tests unitaires et d'intégration (pytest) |
| `backend/app/blockchain/` | Accès au registre, création des clés, service de signature du client et du RSSI |
| `blockchain/` | Contrat Solidity (compilé dans `backend/app/blockchain/contrat.json`) |
| `demo/` | Simulation d'une fraude dans la base, et son annulation |
| `frontend/` | Dashboard Streamlit (connexion, pages) et textes en langage simple |
| `config/` | Inventaire et preuves (exemple : laboratoire fictif) |
| `policies/` | Catalogue des contrôles et référentiels |
| `collectors/` | Scripts de collecte en lecture seule |
| `docs/` | Catalogue des contrôles, format des preuves |

## Installation

Prérequis : Docker Desktop (WSL2) et Docker Compose.

1. Copier `.env.example` en `.env` et remplacer chaque `CHANGE_ME` par une valeur
   aléatoire :
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
2. Démarrer :
   ```bash
   docker compose up -d --build
   ```
3. Ouvrir http://localhost:8501 et se connecter :

   | Identifiant | Mot de passe (`.env`) | Droits |
   |---|---|---|
   | `auditeur` | `GRC_AUDITOR_TOKEN` | Tout voir, lancer un contrôle, suivre les corrections |
   | `rssi` | `GRC_RSSI_CODE` | Comme l'auditeur, et signer les rapports |
   | `client` | `GRC_CLIENT_CODE` | Tout voir sans modifier, et signer les rapports |

4. Cliquer **Lancer le premier contrôle** (auditeur ou RSSI).

Le RSSI crée d'autres comptes, auditeur ou client, depuis la page **Comptes**. Un compte
client créé ainsi lit tout, mais doit saisir le code `GRC_CLIENT_CODE` pour signer.

Arrêt : `docker compose down` (ajouter `-v` pour supprimer aussi la base,
les clés et la blockchain, sans retour possible).

## Mode démonstration

Avec `GRC_DEMO=1` dans `.env`, chaque nouveau contrôle passe à l'étape suivante du scénario
`config/demo.yaml` (corrections, puis erreur, puis réparation), avant de revenir au départ.
Les réglages sont simulés en mémoire ; les verdicts et la note sont calculés par le vrai
moteur. L'étape est affichée dans l'interface et inscrite dans le rapport certifié. Avec
`GRC_DEMO=0`, seuls les fichiers de `config/evidence/` comptent.

## Utilisation de l'API

Toutes les routes `/api/v1`, sauf la connexion, exigent l'en-tête `X-API-Key` (jeton défini dans `.env`).
L'API n'est pas exposée hors du réseau Docker ; depuis un conteneur :

| Méthode | Route | Rôle minimal |
|---|---|---|
| GET | `/api/v1/inventory`, `/controls`, `/frameworks` | viewer |
| POST | `/api/v1/inventory/validate` (corps YAML) | auditor |
| POST | `/api/v1/audits` | auditor |
| GET | `/api/v1/audits`, `/audits/{id\|latest}`, `/audits/{id}/results` | viewer |
| GET | `/api/v1/audits/{id}/report?format=csv\|json` | viewer |
| GET / PATCH | `/api/v1/risks`, `/api/v1/risks/{id}` | viewer / auditor |
| GET | `/api/v1/certification`, `/audits/{id}/certification` (vérification) | viewer |
| POST | `/api/v1/audits/{id}/certification` (enregistrement) | auditor |
| GET | `/api/v1/activity` | admin |
| POST | `/api/v1/connexion` (identifiant, mot de passe) | aucun |
| GET / POST / PATCH | `/api/v1/comptes`, `/api/v1/comptes/{id}` | rssi seulement |

## Ajouter un actif

1. Exécuter le collecteur adapté sur la machine cible (lecture seule), par ex.
   `sudo ./collectors/linux/collect_linux_evidence.sh > srv-app02.json`.
2. Copier le fichier dans `config/evidence/`.
3. Déclarer l'actif dans `config/inventory.yaml` (type, criticité, catégories de
   données, `source.connector: file`, `source.path: srv-app02.json`).
4. Lancer un audit. Format détaillé : [docs/evidence-format.md](docs/evidence-format.md).

## Développement et tests

```bash
python -m venv .venv
.venv/Scripts/pip install -r backend/requirements-dev.txt   # Windows
cd backend && ../.venv/Scripts/python -m pytest
cd .. && .venv/Scripts/python -m pytest frontend/tests
```

Sous Windows, les trois tests du contrat sont ignorés (`web3[tester]` ne s'y installe
pas) ; ils s'exécutent sous Linux et dans GitHub Actions.

Recompiler le contrat après modification, puis reporter `abi` et `bin` dans `contrat.json` :

```bash
docker run --rm -v "$PWD/blockchain:/s:ro" ethereum/solc:0.8.30 --optimize --evm-version london --combined-json abi,bin /s/RegistreRapports.sol
```

## Limites

- Les correspondances avec les référentiels sont indicatives : des contrôles
  techniques ne suffisent pas à démontrer une conformité globale (mesures
  organisationnelles, documentation, contrats…).
- Pas de double authentification, et un utilisateur ne peut pas changer son mot de passe.
  Un identifiant est bloqué cinq minutes après cinq échecs. Le site reste limité à `127.0.0.1` :
  pour un accès à distance, ajouter HTTPS et une gestion de comptes complète.
- Le client et le RSSI signent depuis le site de l'auditeur : leur clé reste dans leur
  propre service, mais leur mot de passe passe par ce site.
- Les audits sont synchrones (adapté à un laboratoire ou à quelques dizaines d'actifs).

- La blockchain prouve qu'un rapport n'a pas changé depuis son dépôt, pas que l'audit
  est juste. En démonstration, les trois nœuds et les trois clés sont sur la même
  machine ; en réel, chaque partie doit héberger les siens.
- Un rapport déposé ne peut pas être effacé : les responsables et le suivi des risques
  n'y figurent pas, mais les preuves peuvent contenir des noms de comptes.

## État du projet

| Partie | État |
|---|---|
| 01 — Socle Docker | Terminé |
| 02 — Inventaire dynamique | Terminé |
| 03 — Catalogue des règles | Terminé, à valider ([docs/controls-catalog.md](docs/controls-catalog.md)) |
| 04 — Connecteurs et collecteurs | Terminé |
| 05 — Moteur de conformité | Terminé |
| 06 — Persistance et risques | Terminé |
| 07 — Dashboard et rapports | Terminé |
| 08 — Tests, sécurité, documentation | Terminé |
| 09 — Blockchain (auditeur, client, RSSI) | Terminé |
| 10 — Connexion et comptes | Terminé |

## Auteur

Mohamed Amine EL-BAKKOURI
