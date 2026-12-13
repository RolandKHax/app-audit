# Rapport d'audit de sécurité applicative

## OWASP Juice Shop v20.5.0 et crAPI — laboratoires locaux

**Audit des applications à l'aide de Caido et Burp Suite**  
Module « Cybersécurité et audit de sécurité » — Sujet I.1

---

| | |
|---|---|
| **Cible** | OWASP Juice Shop v20.5.0, `http://127.0.0.1:3000` |
| **Type d'audit** | Audit de sécurité web et API, boîte grise, environnement de laboratoire |
| **Période des tests** | 2–13 décembre 2026 (preuves horodatées) |
| **Version du rapport** | 1.3 — 13 décembre 2026 |
| **Auditeurs** | Chafiq Boulghallat et KPADENOU Kossi Roland |
| **Établissement** | Université Sultan Moulay Slimane — ENSA Béni Mellal, filière IACS |
| **Encadrant** | Pr. Abdelhadi Zinneddine |
| **Confidentialité** | Usage pédagogique — laboratoire synthétique, aucune donnée de production |

> **Avertissement méthodologique.** Les preuves HTTP reproductibles sont conservées dans `audit/evidence/`; les résultats crAPI et leurs limites sont dans `audit/crapi/`. L'annexe H contient des captures authentiques sélectionnées et expurgées. Les captures de travail avec jetons ou données personnelles ne sont pas publiées.

---

## Résumé exécutif

### Objet et démarche

La campagne principale porte sur **OWASP Juice Shop v20.5.0** (`127.0.0.1:3000`); une campagne complémentaire, distincte, porte sur **OWASP crAPI** (`127.0.0.1:8888`). L'objectif est de mettre en œuvre une démarche d'audit structurée — cadrage, cartographie, tests manuels et automatisés, qualification du risque, rapport et plan de remédiation — et d'illustrer l'usage de **Burp Suite** et **Caido** comme proxys d'interception.

La méthodologie s'appuie sur l'**OWASP Web Security Testing Guide 4.2**, l'**OWASP Application Security Verification Standard 5.0**, l'**OWASP Top 10:2025** et l'**OWASP API Security Top 10:2023**. Les risques sont cotés avec **CVSS v3.1** (formule officielle FIRST), puis reliés aux contrôles ISO/IEC 27001:2022, au RGPD et à PCI DSS v4.0.1.

### Chiffres clés

| Indicateur | Valeur |
|---|---:|
| Constats de vulnérabilité documentés | **19** |
| Constats **confirmés** par une preuve serveur | **16** |
| Constats **partiels / à réconcilier** | **3** (F02, F10, F11) |
| Hypothèse **non confirmée** | **0** |
| Contrôles négatifs | **1** (F20) |
| Vulnérabilités critiques (CVSS ≥ 9.0) | **2** |
| Vulnérabilités élevées (7.0–8.9) | **1** confirmée (+1 potentielle) |
| Vulnérabilités moyennes (4.0–6.9) | **13** confirmées (+2 partielles/à réconcilier) |
| Vulnérabilités faibles (0.1–3.9) | **0** |

**Répartition des 16 constats confirmés** : 2 critiques, 1 élevé, 13 moyens, 0 faible.

**Campagne crAPI, hors décompte Juice Shop** : CAPI-01 documente un accès intercompte à la localisation d'un véhicule (`200` avec le même identifiant sous A et B), selon l'association des comptes déclarée par l'auditeur. Les tests de validation JWT n'ont montré aucun contournement. Les essais de changement de numéro sont partiels, car l'association entre jeton et propriétaire du numéro n'est pas suffisamment établie dans les captures.

### Principaux risques

1. **Contournement d'authentification par injection SQL (F01, 9.8)** — la requête `POST /rest/user/login` avec `{"email":"' OR 1=1--"}` retourne un jeton administrateur. Un attaquant non authentifié obtient le contrôle total de l'application.
2. **Réinitialisation du mot de passe par réponse de sécurité devinable (F12, 9.1)** — la question de sécurité de `jim` est divulguée sans authentification et sa réponse (`Samuel`) permet de changer son mot de passe. Le mécanisme est en outre dépourvu de verrouillage efficace.
3. **JWT non signé accepté (F03, 8.2)** — un jeton `alg=none` forgé pour `admin@juice-sh.op` est accepté et donne accès à `GET /api/Users` (liste des 29 comptes).
4. **Contrôle d'accès défaillant (F05, 6.5 ; F06, 4.3)** — un client lit le panier d'un autre client, modifie ses articles et énumère l'annuaire complet des utilisateurs (e-mails, rôles, dernière IP).
5. **XXE potentielle sur le dépôt de fichier (F10, 6.5 potentiel)** — une ancienne preuve brute montre `/etc/passwd` reflété, mais le rejeu Burp actuel reçoit `410` sans contenu XML ni fichier. Le résultat doit être réconcilié avant de présenter F10 comme confirmé.

### Recommandations prioritaires

| Priorité | Action | Constats concernés | Échéance |
|---|---|---|---|
| **P1** | Paramétrer toutes les requêtes SQL ; supprimer la concaténation dans l'authentification et la recherche | F01, F02 | 7 jours |
| **P1** | Remplacer les questions de sécurité par un reset par jeton à usage unique, avec rate-limiting et notification | F12, F13 | 7 jours |
| **P1** | Rejeter les JWT `alg=none` et vérifier systématiquement la signature | F03 | 7 jours |
| **P2** | Contrôler l'appartenance des objets et les rôles sur chaque endpoint (BOLA/BFLA) | F05, F06, F07 | 30 jours |
| **P2** | Vérifier le runtime concerné par l'ancienne preuve XXE ; si confirmé, désactiver les entités externes et supprimer l'endpoint déprécié | F10 | 30 jours |
| **P3** | Durcir la configuration : en-têtes, CORS, erreurs, endpoints publics, politique de mot de passe, rate-limiting | F04, F08, F09, F14–F18 | 90 jours |

### Limites

Trois constats restent partiels ou à réconcilier dans le runtime GUI : **F02** (erreurs SQL observées, extraction UNION non obtenue), **F10** (ancienne preuve brute positive, rejeu Burp actuel `410` sans contenu de fichier) et **F11** (aucun callback SSRF vers le listener). F19 est maintenant confirmé par l'acceptation du coupon dérivé avec une remise de 10 %. Pour F10, la différence entre l'ancien chemin (`/home/user/.local/opt/...`) et le conteneur courant (`/juice-shop/...`) doit être éclaircie.

---

## 1. Contexte et cadre de l'audit

### 1.1 Commanditaire et objectifs

Le projet s'inscrit dans le module « Cybersécurité et audit de sécurité » et vise à démontrer la maîtrise d'une démarche d'audit d'applications web et d'API à l'aide de proxys d'interception. Les objectifs opérationnels sont les suivants :

- délimiter un périmètre et formaliser une autorisation de test ;
- cartographier une application single-page (Angular) et son API REST (Node.js/Express) ;
- identifier et valider des vulnérabilités représentatives de l'OWASP Top 10 et de l'API Top 10 ;
- qualifier le risque avec CVSS v3.1 et le relier aux référentiels de conformité ;
- produire un rapport exploitable par des décideurs et des développeurs ;
- proposer un plan de remédiation priorisé et vérifiable.

### 1.2 Périmètre

**Inclus** :

- application OWASP Juice Shop v20.5.0, accessible sur `http://127.0.0.1:3000` ;
- interface web Angular et endpoints REST `/rest/...` et `/api/...` ;
- authentification, sessions JWT, contrôle d'accès, paniers, recherche, upload, profil, feedbacks, coupons, réinitialisation de mot de passe ;
- configuration HTTP (en-têtes, CORS, erreurs) et endpoints publics.

**Exclu** :

- toute cible autre que `127.0.0.1:3000` ;
- les tests de déni de service, d'ingénierie sociale et d'exploitation physique ;
- les tests sur des données réelles ou des comptes de production ;
- la couverture exhaustive de crAPI : seule une campagne ciblée est présentée en section 8 ;
- l'analyse du code source au-delà des éléments nécessaires à la compréhension des constats.

### 1.3 Cadre juridique et éthique

Même sur un laboratoire local, l'audit est encadré par une autorisation écrite. Le modèle `templates/autorisation_test.md` précise la cible, la période, les techniques autorisées, les limites et les règles de confidentialité. Les principes appliqués sont :

- **autorisation préalable** et périmètre explicite ;
- **minimisation** : aucune donnée personnelle réelle, aucun test au-delà du nécessaire ;
- **traçabilité** : chaque test est horodaté et associé à une preuve ;
- **confidentialité** : les preuves restent dans le dossier de rendu ;
- **non-dommage** : pas de modification destructive, pas de déni de service.

Le cadre théorique complet (RGPD, NIS2, DORA, ISO/IEC 27001, PCI DSS) est développé dans le dossier théorique (`theorique/dossier_theorique.md`).

### 1.4 Référentiels

| Référentiel | Usage dans l'audit |
|---|---|
| OWASP WSTG 4.2 | Structuration des catégories de tests (INPV, ATHN, ATHZ, SESS, BUSL, CONF, ERRH, CLNT) |
| OWASP ASVS 5.0.0 | Exigences de vérification (injection, authentification, autorisation, sessions, validation, erreurs) |
| OWASP Top 10:2025 | Classification des risques applicatifs |
| OWASP API Security Top 10:2023 | Classification des risques API (BOLA, BFLA, authentification, consommation, inventaire) |
| CVSS v3.1 | Cotation de la sévérité technique |
| ISO/IEC 27001:2022 (Annexe A) | Rattachement aux contrôles de sécurité |
| RGPD | Confidentialité, minimisation, sécurité du traitement |
| PCI DSS v4.0.1 | Exigences de développement sécurisé et de protection des données de paiement |

### 1.5 Organisation et planning

| Phase | Période | Livrable |
|---|---|---|
| Cadrage, autorisation, préparation du lab | 1er–2 décembre 2026 | `lab/docker-compose.yml`, `lab/README.md` |
| Reconnaissance et cartographie | 2 décembre 2026 | Journal de test, endpoints |
| Tests manuels et scripts | 2 décembre 2026 | 57 preuves T01–T12, `results.json` |
| Deuxième et troisième passes | 2 décembre 2026 | Preuves R2_*, R3_* |
| Revue qualité, recalcul CVSS, mappings | 10 décembre 2026 | Fiches corrigées, grille, plan |
| Rédaction du rapport | 10 décembre 2026 | Ce document |

---

## 2. Méthodologie

### 2.1 Approche

L'audit combine une approche **manuelle structurée** (raisonnement par catégories WSTG, rejeu de requêtes, observation des réponses) et une **automatisation ciblée** (scripts Python `requests`) pour garantir la reproductibilité et l'horodatage des preuves. La démarche est en **boîte grise** : l'auditeur connaît l'architecture et dispose de comptes de test, mais n'a pas accès au code de production.

### 2.2 Phases

1. **Cadrage** : objectifs, périmètre, autorisation, critères d'arrêt.
2. **Reconnaissance** : identification des technologies, des routes et des points d'entrée.
3. **Cartographie** : construction d'une carte des endpoints `/rest/` et `/api/`, des rôles et des flux.
4. **Tests** : authentification, session, contrôle d'accès, injection, configuration, logique métier.
5. **Validation** : reproduction, élimination des faux positifs, distinction confirmé/partiel/non confirmé.
6. **Cotation** : CVSS v3.1, impact métier, priorités.
7. **Rédaction** : rapport, grille de conformité, plan de remédiation.
8. **Restitution** : soutenance, démonstration, limites et perspectives.

### 2.3 Outils

| Outil | Usage |
|---|---|
| Burp Suite Community | Proxy, historique, Repeater et Decoder pour les tests Juice Shop |
| Caido | Alternative légère : historique, Replay, Findings, Workflows |
| Python 3 + `requests` | Scripts reproductibles, génération des preuves brutes |
| Docker Compose | Déploiement du lab Juice Shop v20.5.0 |
| `audit_lib.py` | Calcul CVSS v3.1, forge de JWT, helpers HTTP |
| Firefox | Navigation, rejeu, export éventuel du rapport |

### 2.4 Critères de qualification

| Statut | Définition | Conséquence |
|---|---|---|
| **Confirmé** | Le comportement est reproduit par une requête et une réponse serveur non ambiguës ; l'impact est démontré. | Compté dans le risque, planifié. |
| **Partiel** | Le vecteur est démontré (erreur, comportement), mais l'impact final n'est pas prouvé. | Hors décompte confirmé ; action de confirmation. |
| **Non confirmé** | Le test n'a pas reproduit la vulnérabilité (code invalide, hypothèse non vérifiée). | Hors décompte ; test à refaire ou hypothèse à rejeter. |
| **Contrôle négatif** | Le test montre l'absence de vulnérabilité sur le vecteur testé. | Documenté comme point positif, pas comme vulnérabilité. |

### 2.5 Cotation CVSS v3.1

Les scores sont calculés avec la formule officielle FIRST implémentée dans `audit/scripts/audit_lib.py` (fonction `cvss31`). Deux vecteurs de référence ont été vérifiés :

- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → **9.8** ;
- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → **7.5**.

Les seuils qualitatifs retenus sont : **Critique** 9.0–10.0 ; **Élevé** 7.0–8.9 ; **Moyen** 4.0–6.9 ; **Faible** 0.1–3.9 ; **Aucun** 0.0. La cotation est technique : elle ne remplace pas une analyse d'impact métier, qui est développée dans les fiches et le plan de remédiation.

> **Point de vigilance.** Les scores des constats partiels (F02, F10, F11) décrivent des scénarios à réconcilier et ne sont pas agrégés au risque confirmé.

### 2.6 Limites méthodologiques

- **Lab indisponible lors de la revue finale** : Docker était arrêté et aucun service n'écoutait sur `127.0.0.1:3000` le 10 décembre 2026. Les preuves datent du 2 décembre 2026 et n'ont pas pu être rejouées ce jour-là.
- **Captures GUI sélectionnées** : l'annexe H contient des copies expurgées. Les originaux de travail avec Bearer, cookies et données personnelles ne sont pas inclus dans le dépôt public. Pour F04, l'auditeur confirme avoir rejoué le même jeton après logout ; les deux réponses sur le panier 6 de l'utilisateur 26 sont `200`. Pour F05, rapprocher le jeton décodé `customer` de celui de la requête annuaire comme indiqué dans le journal.
- **Pas d'OAST** : F11 n'a pas bénéficié d'un service de callback externe (Burp Collaborator ou équivalent).
- **Sessions de test** : certaines preuves T05 contiennent un cookie résiduel de la session administrateur ; les preuves R2_08, R3_06 et R2_10 ont été produites avec des sessions propres. Le rejeu GUI doit utiliser deux profils distincts.
- **Pas de re-test après remédiation** : le plan définit les critères, mais les corrections n'ont pas été appliquées ni vérifiées.

---

## 3. Cartographie de l'application

### 3.1 Architecture

OWASP Juice Shop v20.5.0 est une application de démonstration moderne :

- **Frontend** : Angular (single-page application), services REST, gestion de panier et de session côté client.
- **Backend** : Node.js 22, Express, API REST exposée sous `/rest/` et `/api/`.
- **Base de données** : SQLite, embarquée dans le conteneur.
- **Authentification** : JWT signés (RS256) pour les sessions normales ; cookie `token` et en-tête `Authorization`.
- **Déploiement** : conteneur Docker `bkimminich/juice-shop:v20.5.0`, port `3000` lié à `127.0.0.1`.

### 3.2 Surface d'attaque

| Domaine | Endpoints représentatifs | Risques testés |
|---|---|---|
| Authentification | `POST /rest/user/login`, `POST /rest/user/logout` | SQLi (F01), JWT (F03), session (F04), rate-limit (F09) |
| Inscription | `POST /api/Users` | Mass assignment (F07), mot de passe faible (F08) |
| Réinitialisation | `GET /rest/user/security-question`, `POST /rest/user/reset-password` | Divulgation (F13), reset (F12) |
| Recherche | `GET /rest/products/search?q=` | SQLi (F02 — partiel), erreurs (F16) |
| Panier | `GET /rest/basket/:id`, `GET/PUT /api/BasketItems/:id` | BOLA (F05, F06), logique (F18) |
| Comptes | `GET /api/Users`, `GET /api/Users/:id` | BFLA/BOLA (F05) |
| Profil | `POST /profile/image/url` | SSRF (F11 — partiel) |
| Upload | `POST /file-upload` | XXE (F10) |
| Feedbacks | `GET/POST /api/Feedbacks/` | XSS stocké (F20 — négatif) |
| Coupons | `PUT /rest/basket/:id/coupon/:code` | Coupon dérivé accepté (F19) |
| Configuration | `/`, `/api/*`, `/ftp/`, `/support/logs`, `/metrics`, `/api-docs` | En-têtes (F15), CORS (F14), endpoints (F17) |

### 3.3 Comptes et données de test

| Compte | Rôle | Usage |
|---|---|---|
| `admin@juice-sh.op` | admin | Cible de F01/F03 ; lecture de l'annuaire |
| `jim@juice-sh.op` | customer | Cible de F12/F13 (question : « Your eldest siblings middle name? », réponse : `Samuel`) |
| `auditeur.a.f13310@example.com` | customer | Compte A pour les tests BOLA/BFLA |
| `auditeur.b...@example.com` | customer | Compte B pour les tests BOLA/BFLA |

Les données sont synthétiques et recréées par le lab. Aucune donnée personnelle réelle n'est utilisée.

### 3.4 Cartographie des endpoints sensibles

```text
/rest/user/login              POST   authentification (F01, F09)
/rest/user/logout             POST   déconnexion (F04)
/rest/user/security-question  GET    question de sécurité (F13)
/rest/user/reset-password     POST   réinitialisation (F12)
/rest/products/search         GET    recherche (F02, F16)
/rest/basket/:id              GET    panier (F05, F18)
/api/BasketItems/:id          GET/PUT articles de panier (F05, F06, F18)
/api/Users                    GET    annuaire (F05 — BFLA)
/api/Users/:id                GET    fiche utilisateur (F05 — BOLA)
/profile/image/url            POST   image par URL (F11)
/file-upload                  POST   upload XML (F10)
/api/Feedbacks/               GET/POST feedbacks (F20)
/rest/basket/:id/coupon/:code PUT    coupon (F19)
/ftp/                         GET    listing public (F17)
/support/logs                 GET    journaux publics (F17)
/metrics                      GET    métriques (F17)
/api-docs/                    GET    documentation (F17)
```

---

## 4. Synthèse des constats

### 4.1 Vue d'ensemble

| Sévérité | Confirmés | Partiels | Hypothèse | Total |
|---|---:|---:|---:|---:|
| Critique | 2 | 0 | 0 | 2 |
| Élevé | 1 | 1 | 0 | 2 |
| Moyen | 13 | 2 | 0 | 15 |
| Faible | 0 | 0 | 0 | 0 |
| **Total** | **16** | **3** | **0** | **19** |

### 4.2 Tableau récapitulatif

| ID | Constat | Sévérité | CVSS | OWASP 2025 | API 2023 | Statut |
|---|---|---|---:|---|---|---|
| F01 | Contournement d'authentification par SQLi | Critique | 9.8 | A05 | API2 | Confirmé |
| F12 | Réinitialisation du mot de passe de `jim` | Critique | 9.1 | A07 | API2 | Confirmé |
| F03 | JWT `alg=none` accepté | Élevé | 8.2 | A07 | API2 | Confirmé |
| F02 | SQLi sur la recherche (extraction non démontrée) | Élevé (potentiel) | 7.5 | A05 | — | Partiel |
| F05 | BOLA panier + BFLA annuaire | Moyen | 6.5 | A01 | API1/API5 | Confirmé |
| F07 | Mass assignment du rôle `admin` | Moyen | 6.5 | A01 | API3 | Confirmé |
| F08 | Mot de passe faible accepté | Moyen | 6.5 | A07 | API2 | Confirmé |
| F09 | Absence de rate-limiting au login | Moyen | 6.5 | A07 | API2/API4 | Confirmé |
| F10 | XXE potentielle sur `/file-upload` | Moyen (potentiel) | 6.5 | A05 | — | À réconcilier ; non reproduit en GUI |
| F04 | Jeton valide après déconnexion | Moyen | 5.4 | A07 | API2 | Confirmé |
| F11 | SSRF potentielle (callback non observé) | Moyen | 5.4 | A01 | API7 | Partiel |
| F13 | Question de sécurité divulguée | Moyen | 5.3 | A07 | API2 | Confirmé |
| F14 | CORS `*` | Moyen | 5.3 | A02 | API8 | Confirmé |
| F15 | En-têtes de sécurité manquants | Moyen | 5.3 | A02 | API8 | Confirmé |
| F16 | Erreurs détaillées | Moyen | 5.3 | A10 | API8 | Confirmé |
| F17 | Endpoints publics sensibles | Moyen | 5.3 | A02 | API9 | Confirmé |
| F06 | Modification d'un item de panier tiers | Moyen | 4.3 | A01 | API1 | Confirmé |
| F18 | Quantité négative acceptée | Moyen | 4.3 | A06 | API6 | Confirmé |
| F19 | Coupon dérivé accepté, remise 10 % | Moyen | 4.3 | A06 | API6 | Confirmé |

### 4.3 Top 5 des risques et chemins d'attaque

1. **De l'injection SQL à la prise de contrôle (F01)** : `POST /rest/user/login` avec `' OR 1=1--` retourne un JWT admin. L'attaquant accède ensuite à `/api/Users`, aux commandes et aux fonctions d'administration. Chemin : non authentifié → admin → données.
2. **Du reset à la prise de contrôle (F12/F13)** : énumération de l'e-mail → divulgation de la question → devinette de la réponse → changement de mot de passe → connexion. Chemin : non authentifié → compte `jim` → données personnelles.
3. **Du JWT forgé à l'administration (F03)** : un jeton `alg=none` avec `role:admin` est accepté ; l'attaquant n'a besoin d'aucun secret. Chemin : non authentifié → admin → annuaire.
4. **Du BOLA/BFLA à l'énumération (F05/F06)** : un client lit les paniers et l'annuaire, modifie les articles d'un tiers. Chemin : client → données d'autres clients → ciblage.
5. **XXE potentielle (F10)** : une ancienne preuve brute reflète `/etc/passwd`, mais le rejeu GUI courant ne le reproduit pas. Ne pas présenter ce chemin d'attaque comme confirmé avant réconciliation des environnements.

### 4.4 Couverture des référentiels

**OWASP Top 10:2025** :

| Catégorie | Constats | Statut |
|---|---|---|
| A01 Broken Access Control | F05, F06, F07 | Confirmés |
| A02 Security Misconfiguration | F14, F15, F17 | Confirmés |
| A05 Injection | F01 ; F02, F10 | F01 confirmé ; F02 partiel ; F10 à réconcilier |
| A06 Insecure Design | F18, F19 | Confirmés |
| A07 Authentication Failures | F03, F04, F08, F09, F12, F13 | Confirmés |
| A10 Mishandling of Exceptional Conditions | F16 | Confirmé |

**OWASP API Security Top 10:2023** :

| Catégorie | Constats | Statut |
|---|---|---|
| API1 BOLA | F05, F06 | Confirmés |
| API2 Broken Authentication | F01, F03, F04, F08, F09, F12, F13 | Confirmés |
| API3 Broken Object Property Level Authorization | F07 | Confirmé |
| API4 Unrestricted Resource Consumption | F09 | Confirmé |
| API5 BFLA | F05 | Confirmé |
| API6 Unrestricted Access to Sensitive Business Flows | F18, F19 | Confirmés |
| API7 SSRF | F11 | Partiel |
| API8 Security Misconfiguration | F14, F15, F16 | Confirmés |
| API9 Improper Inventory Management | F17 | Confirmé |

**Lecture** : les constats confirmés couvrent six catégories du Top 10 2025 et huit catégories de l'API Top 10 2023. Les catégories A03 (Software Supply Chain Failures), A04 (Cryptographic Failures), A08 (Software and Data Integrity Failures) et A09 (Security Logging and Alerting Failures) n'ont pas été testées de manière dédiée dans ce périmètre ; elles constituent des angles morts à couvrir lors d'un audit ultérieur.

---

## 5. Constats détaillés

> Les fiches complètes sont dans `audit/findings/`. Cette section en présente une synthèse exploitable, avec les preuves, l'impact et la remédiation. Les constats partiels sont traités séparément en section 5.4.

### 5.1 Constats critiques

#### F01 — Contournement d'authentification par injection SQL

| | |
|---|---|
| **Sévérité** | Critique — CVSS 9.8 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **CWE** | CWE-89 |
| **Référentiels** | A05 Injection ; API2 Broken Authentication ; ASVS V1.2, V6.3 ; WSTG-INPV-05 |
| **Preuves** | `T06_contournement_authentification.txt`, `T06_temoin_authentification.txt` |

**Description.** L'endpoint `POST /rest/user/login` construit la requête SQL à partir des champs `email` et `password` sans paramétrage. La charge `' OR 1=1--` neutralise la clause de mot de passe et retourne le premier compte de la table, en l'occurrence `admin@juice-sh.op`.

**Reproduction.**

```http
POST /rest/user/login HTTP/1.1
Content-Type: application/json

{"email":"' OR 1=1--","password":"x"}
```

Réponse observée : `HTTP/1.1 200 OK`, corps JSON contenant un JWT dont le payload décodé contient `{"data":{"id":1,"email":"admin@juice-sh.op","role":"admin"}}`. La requête témoin avec un mot de passe invalide retourne `401`.

**Impact.** Prise de contrôle du compte administrateur sans authentification. Accès à l'ensemble des données et fonctions d'administration, pivot vers les autres constats (F03, F05, F12).

**Remédiation.** Requêtes paramétrées (Sequelize/ORM) sur tous les accès à la base ; ne jamais concaténer l'e-mail ou le mot de passe ; validation stricte ; journalisation des tentatives anormales ; tests de non-régression.

#### F12 — Réinitialisation du mot de passe par réponse de sécurité devinable

| | |
|---|---|
| **Sévérité** | Critique — CVSS 9.1 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| **CWE** | CWE-640, CWE-307 |
| **Référentiels** | A07 Authentication Failures ; API2 ; ASVS V6.4 ; WSTG-ATHN-09 |
| **Preuves** | `R2_04_reinitialisation_mdp.txt`, `R3_07_reset_password_jim.txt` |

**Description.** `POST /rest/user/reset-password` permet de changer le mot de passe d'un compte à partir de l'e-mail et de la réponse à la question de sécurité, sans authentification ni confirmation par courriel. La question de `jim` est divulguée par `GET /rest/user/security-question?email=jim@juice-sh.op` ; sa réponse (`Samuel`) est devinable. La réponse `200` retourne l'objet utilisateur avec le nouveau hachage.

**Reproduction.**

```http
POST /rest/user/reset-password HTTP/1.1
Content-Type: application/json

{"email":"jim@juice-sh.op","answer":"Samuel","new":"NewPass!2026","repeat":"NewPass!2026"}
```

Réponse observée : `HTTP/1.1 200 OK` avec `{"user":{"id":2,"email":"jim@juice-sh.op","password":"8bec...","updatedAt":"..."}}`.

**Absence de verrouillage.** 20 tentatives avec de fausses réponses et un `X-Forwarded-For` tournant retournent `401`, sans `429` (R2_04). La limitation est donc contournable ou absente.

**Impact.** Prise de contrôle de comptes utilisateurs par devinette ou ingénierie sociale ; réutilisation du mot de passe sur d'autres services.

**Remédiation.** Supprimer les questions de sécurité ; reset par jeton aléatoire à usage unique, entropie forte, expiration courte, rate-limiting par compte et par IP, notification à l'utilisateur, invalidation des sessions existantes.

### 5.2 Constat élevé

#### F03 — JWT `alg=none` accepté

| | |
|---|---|
| **Sévérité** | Élevé — CVSS 8.2 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` |
| **CWE** | CWE-347 |
| **Référentiels** | A07 ; API2 ; ASVS V9.1 ; WSTG-SESS-01, WSTG-ATHN-04 |
| **Preuves** | `R2_07_jwt_alg_none.txt`, `R3_05_jwt_alg_none.txt` |

**Description.** L'application accepte un JWT dont l'en-tête déclare `"alg":"none"` et dont la signature est vide. Un jeton forgé pour `admin@juice-sh.op` permet d'appeler `GET /api/Users` avec succès et de lister les 29 comptes.

**Reproduction.** Construire l'en-tête `{"alg":"none","typ":"JWT"}` et le payload `{"data":{"id":1,"email":"admin@juice-sh.op","role":"admin"},"iat":...,"exp":...}`, puis appeler :

```http
GET /api/Users HTTP/1.1
Authorization: Bearer <jeton_forgé>
```

Réponse observée : `200 OK`, liste des comptes dont l'administrateur.

**Impact.** Usurpation d'identité et élévation de privilèges sans secret. Combiné à F05, accès à l'annuaire complet.

**Remédiation.** Liste blanche d'algorithmes (RS256/HS256), vérification obligatoire de la signature et de la clé, rejet explicite de `none`, rotation des clés, tests automatisés.

### 5.3 Constats moyens confirmés

#### F05 — Contrôle d'accès défaillant : panier et annuaire

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 6.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| **CWE** | CWE-639 (BOLA), CWE-285 (BFLA) |
| **Référentiels** | A01 ; API1, API5 ; ASVS V8.2, V8.3 ; WSTG-ATHZ-02, WSTG-ATHZ-04 |
| **Preuves** | `T05_bola_panier_d_un_autre_utilisateur.txt`, `T05_bola_lecture_article_panier.txt`, `T05_bola_fiche_utilisateur.txt`, `T05_bfla_liste_des_utilisateurs.txt`, `R2_10_jeton_apres_logout.txt` |

**Description.** Le contrôle d'accès s'arrête à l'authentification. Un client A (id 27, rôle `customer`) peut :

- lire le panier 8 du compte B (`GET /rest/basket/8` → `200`) ;
- lire l'article 10 de B (`GET /api/BasketItems/10` → `200`) ;
- lire la fiche de B (`GET /api/Users/28` → `200`) ;
- lister tous les comptes (`GET /api/Users/` → `200`, 29 comptes avec e-mails, rôles, dernière IP).

La preuve R2_10 a été produite avec une session neuve et un jeton client décodé (payload contenant `id: 27` et `role: customer`), ce qui exclut un effet de cookie administrateur.

**Nuance.** Les preuves T05 contiennent un cookie administrateur résiduel en plus de l'en-tête `Authorization` du client A ; la lecture BOLA du panier doit donc être rejouée avec deux profils distincts. Le BFLA sur `/api/Users` est en revanche confirmé sans ambiguïté par R2_10, et l'écriture BOLA sur l'item 10 du panier 8 par R2_08 (jeton client A, aucun cookie).

**Impact.** Divulgation de données personnelles et commerciales, énumération des comptes, ciblage phishing et bourrage d'identifiants. Atteinte à la vie privée.

**Remédiation.** Autorisation objet et fonctionnelle côté serveur ; réserver `/api/Users` aux administrateurs ; filtrer les champs ; tests A/B automatisés dans la CI.

#### F06 — Modification d'un article de panier tiers

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 4.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| **CWE** | CWE-639 |
| **Référentiels** | A01 ; API1 ; ASVS V8.2, V8.3 ; WSTG-ATHZ-04 |
| **Preuves** | `R2_08_bola_panier_tiers.txt`, `R3_06_bola_item_panier.txt` |

**Description.** `PUT /api/BasketItems/10` avec le jeton de A modifie la quantité de l'article appartenant au panier de B (`200 OK`). La première passe avait retourné `400` avec une quantité invalide ; les passes R2/R3 confirment la modification avec une quantité valide.

**Impact.** Altération du panier d'un tiers, manipulation des commandes et des totaux.

**Remédiation.** Vérifier l'appartenance de l'item via la jointure panier/utilisateur ; refuser toute modification si l'utilisateur n'est pas propriétaire ; journaliser les accès refusés.

#### F07 — Mass assignment du rôle `admin`

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 6.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| **CWE** | CWE-915 |
| **Référentiels** | A01 ; API3 ; ASVS V8.3, V15.3 ; WSTG-BUSL-03 |
| **Preuves** | `T02_mass_assignment_role_admin.txt` |

**Description.** `POST /api/Users` accepte le champ `role` fourni par le client. Une inscription avec `"role":"admin"` retourne `201` et un compte avec le rôle `admin`.

**Impact.** Élévation de privilèges immédiate, accès aux fonctions d'administration.

**Remédiation.** Liste blanche des champs d'inscription ; ignorer `role`, `isActive`, `deluxeToken`, `id` fournis par le client ; forcer le rôle `customer` côté serveur.

#### F08 — Mot de passe faible accepté

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 6.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| **CWE** | CWE-521 |
| **Référentiels** | A07 ; API2 ; ASVS V6.2 ; WSTG-ATHN-07 |
| **Preuves** | `T02_inscription_mot_de_passe_faible.txt` |

**Description.** L'inscription avec le mot de passe `1` retourne `201`. Aucune politique de longueur, de complexité ou de liste de mots interdits n'est appliquée côté serveur.

**Impact.** Facilitation du bourrage d'identifiants et de la prise de contrôle de comptes.

**Remédiation.** Politique de mot de passe côté serveur (longueur minimale, liste de mots interdits, vérification contre les fuites connues), MFA pour les comptes sensibles.

#### F09 — Absence de rate-limiting sur la connexion

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 6.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| **CWE** | CWE-307 |
| **Référentiels** | A07 ; API2, API4 ; ASVS V2.4, V6.3 ; WSTG-ATHN-03 |
| **Preuves** | `T03_limitation_des_tentatives.txt` |

**Description.** 15 tentatives de connexion échouées en environ 0,3 seconde retournent toutes `401`, sans `429` ni verrouillage progressif.

**Impact.** Force brute et bourrage d'identifiants à grande échelle.

**Remédiation.** Rate-limiting par compte et par IP, verrouillage progressif, CAPTCHA adaptatif, alertes sur les rafales, surveillance des adresses IP.

#### F10 — XXE potentielle sur l'interface de dépôt de fichier (à réconcilier)

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 6.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| **CWE** | CWE-611 |
| **Référentiels** | A05 ; ASVS V1.2, V5.2 ; WSTG-INPV-07, WSTG-BUSL-09 |
| **Preuves** | `T09_upload_xml_avec_entite_externe.txt` (ancienne exécution) ; `capture_F10_upload_410_no_file_content_A_MASQUER.png` (rejeu Burp actuel) |

**Description.** Une ancienne preuve brute montre `root:x:0:0:...` dans le titre d'une réponse `410`. Le rejeu Burp actuel sur le conteneur reçoit également `410`, mais ne reflète ni le XML ni le contenu du fichier. Les chemins d'exécution diffèrent (`/home/user/.local/opt/...` dans l'ancienne preuve, `/juice-shop/...` dans la réponse actuelle). La résolution XXE est donc historiquement observée dans un environnement, mais non reproduite dans le runtime GUI courant ; F10 reste à réconcilier et ne compte pas parmi les constats confirmés actuels.

**Impact.** Lecture de fichiers serveur (configuration, clés, sources) selon les droits du processus.

**Remédiation.** Désactiver les DTD et entités externes dans le parseur XML ; privilégier JSON ; supprimer l'endpoint déprécié ; limiter les droits du processus.

#### F04 — Jeton valide après déconnexion

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.4 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` |
| **CWE** | CWE-613 |
| **Référentiels** | A07 ; API2 ; ASVS V7.4 ; WSTG-SESS-06 |
| **Preuves** | `R2_10_jeton_apres_logout.txt`, `T04_reutilisation_du_jeton_apres_logout.txt` |

**Description.** Après `POST /rest/user/logout`, l'ancien JWT reste accepté sur `GET /api/Users` et `GET /rest/basket/7` (`200`). Aucune liste de révocation n'est consultée.

**Impact.** Poursuite d'une session après déconnexion, notamment sur un poste partagé ou en cas de vol de jeton.

**Remédiation.** Révocation côté serveur (`jti`), jetons courts + refresh token, invalidation à la déconnexion, stockage sécurisé.

#### F13 — Divulgation de la question de sécurité

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-200 |
| **Référentiels** | A07 ; API2 ; ASVS V6.4 ; WSTG-ATHN-08 |
| **Preuves** | `T03_question_secrete_d_un_tiers.txt`, `R3_07_reset_password_jim.txt` |

**Description.** `GET /rest/user/security-question?email=admin@juice-sh.op` retourne `200` et la question de sécurité sans authentification. L'énumération des comptes est ainsi facilitée.

**Impact.** Facilitation de l'usurpation par ingénierie sociale et devinette.

**Remédiation.** Ne pas divulguer la question avant validation d'un facteur légitime ; supprimer le mécanisme au profit d'un reset par e-mail.

#### F14 — CORS `Access-Control-Allow-Origin: *`

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-942 |
| **Référentiels** | A02 ; API8 ; ASVS V3.5 ; WSTG-CLNT-07 |
| **Preuves** | `T11_cors_api_publique.txt`, `T11_cors_preflight_login.txt` |

**Description.** La réponse au préflight de `/rest/user/login` renvoie `Access-Control-Allow-Origin: *`. La capture ne montre pas `Access-Control-Allow-Credentials: true` et n'autorise pas l'en-tête `authorization`.

**Impact.** Configuration CORS permissive confirmée pour cette route. La lecture de données authentifiées depuis une origine tierce n'a pas été démontrée par le préflight ; ne pas présenter un vol de données comme résultat acquis.

**Remédiation.** Allowlist d'origines, `Vary: Origin`, pas de wildcard avec credentials.

#### F15 — En-têtes de sécurité manquants

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-693 |
| **Référentiels** | A02 ; API8 ; ASVS V3.4 ; WSTG-CONF-07, WSTG-CONF-02 |
| **Preuves** | `T01_en_tetes_page_d_accueil.txt`, `T01_en_tetes_api_produits.txt` |

**Description.** Les réponses HTTP examinées n'ont pas `Content-Security-Policy`, `Referrer-Policy`, `Cross-Origin-Opener-Policy` ni `Cross-Origin-Resource-Policy`. `X-Content-Type-Options`, `X-Frame-Options` et `Permissions-Policy` sont présents. La cible ayant été testée en HTTP, l'absence de HSTS n'est pas une preuve exploitable : HSTS doit être évalué sur HTTPS.

**Impact.** Défense en profondeur limitée pour les politiques de contenu et de référent. Aucun constat de transport HTTPS n'est conclu à partir de cette cible HTTP ; `X-Frame-Options: SAMEORIGIN` atténue le risque de clickjacking.

**Remédiation.** Ajouter HSTS, CSP restrictive (testée en report-only), Referrer-Policy, COOP/CORP ; vérifier l'absence de régression.

#### F16 — Erreurs détaillées

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-209 |
| **Référentiels** | A10 ; API8 ; ASVS V16.5 ; WSTG-ERRH-01, WSTG-ERRH-02 |
| **Preuves** | `T11_erreur_500_commandes.txt`, `T11_erreur_json_malforme.txt`, `T09_upload_xml_avec_entite_externe.txt` |

**Description.** Les erreurs `500` exposent des détails d'implémentation. Le cas `/api/Orders/` renvoie une trace de pile ; le cas B `POST /rest/user/login` avec un JSON malformé retourne aussi `500`, le message de parsing et des chemins internes sous `/juice-shop/...`.

**Impact.** Cartographie de l'arborescence, compréhension du schéma, affinage des injections.

**Remédiation.** Gestionnaire d'erreurs centralisé, messages génériques côté client, logs internes avec identifiant de corrélation.

#### F17 — Endpoints publics sensibles

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 5.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-200 |
| **Référentiels** | A02 ; API9 ; ASVS V13.4 ; WSTG-CONF-04, WSTG-CONF-05 |
| **Preuves** | `T08_listing_repertoire_ftp.txt`, `T08_journaux_exposes.txt`, `T11_endpoint_metrics.txt`, `T11_documentation_api.txt` |

**Description.** `/ftp/` (listing), `/support/logs` (journaux), `/metrics` (Prometheus) et `/api-docs/` (documentation) sont accessibles sans authentification. Le contournement `package.json.bak%2500.md` permet de télécharger un fichier de sauvegarde.

**Impact.** Divulgation de fichiers, journaux, métriques et documentation interne facilitant l'attaque.

**Remédiation.** Restreindre ou supprimer les endpoints de debug ; authentification et autorisation ; inventaire des routes ; désactiver le listing.

#### F18 — Quantité négative acceptée dans le panier

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 4.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| **CWE** | CWE-840 |
| **Référentiels** | A06 ; API6 ; ASVS V2.3 ; WSTG-BUSL-01, WSTG-BUSL-06 |
| **Preuves** | `T12_quantite_negative.txt`, `T12_verification_quantite.txt`, captures Burp de quantité `-5` |

**Description.** Une quantité négative (`-5`) est acceptée et enregistrée dans le panier. L'auditeur confirme que le panier était vide avant le checkout, qui retourne `200` avec un identifiant de confirmation. Le GET suivant montre un panier vide. La capture ne montre pas séparément l'état pré-checkout ; cette précondition est rapportée par l'auditeur.

**Impact.** La quantité négative peut fausser le calcul du panier. Aucun montant final négatif ni avantage financier réalisé n'a été démontré.

**Remédiation.** Validation métier côté serveur (quantité entière positive, panier non vide, total ≥ 0), tests de régression, revue des flux de commande.

### 5.4 Constats partiels

#### F02 — Injection SQL sur la recherche (PARTIEL)

| | |
|---|---|
| **Sévérité potentielle** | Élevé — CVSS 7.5 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **CWE** | CWE-89 |
| **Référentiels** | A05 ; ASVS V1.2 ; WSTG-INPV-05 |
| **Preuves** | `T06_erreur_sql_recherche.txt`, `T06_injection_booleenne_vrai.txt`, `T06_injection_booleenne_faux.txt`, `R2_05`, `R3_02` |

**Ce qui est démontré.** Le paramètre `q` atteint la requête SQL : les charges `apple' AND 1=1--`, `apple' AND 1=2--` et les variantes `UNION SELECT ... FROM Users--` déclenchent des erreurs `500` avec `SQLITE_ERROR: incomplete input` ou `syntax error`. Le comportement anormal et les messages d'erreur confirment un défaut de paramétrage.

**Ce qui n'est pas démontré.** Aucune extraction de la table `Users` n'a abouti : les charges UNION retournent `500` et aucune ligne (e-mail, hash) n'apparaît. Le nombre de colonnes du `SELECT` Products n'a pas été aligné.

**Pourquoi le statut est partiel.** Un `500` prouve que l'entrée atteint le SQL, mais pas que l'attaquant peut lire des données. Sans extraction, l'impact de confidentialité (C:H) n'est pas établi. Le score 7.5 décrit donc un scénario potentiel.

**Action de confirmation.** Déterminer le nombre exact de colonnes, construire une charge UNION compatible, vérifier l'apparition d'une ligne `Users`. Si l'extraction échoue, requalifier le constat en « erreurs SQL non exploitées » et ajuster le score.

#### F11 — SSRF potentielle sur `/profile/image/url` (PARTIEL)

| | |
|---|---|
| **Sévérité potentielle** | Moyen — CVSS 5.4 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L` |
| **CWE** | CWE-918 |
| **Référentiels** | A01 ; API7 ; ASVS V1.3 ; WSTG-INPV-19 |
| **Preuves** | `R2_06_ssrf_listener.txt`, `R3_04_ssrf_url_utilisateur.txt` |

**Ce qui est démontré.** L'endpoint `POST /profile/image/url` accepte une URL fournie par l'utilisateur et la traite côté serveur. Le code de l'application contient un mécanisme de défi spécifique à la SSRF, ce qui confirme que le serveur effectue une requête réseau.

**Ce qui n'est pas démontré.** Un listener local sur `127.0.0.1:4444` n'a reçu aucune requête ; la réponse observée est un `302` vers `/profile`. Aucun callback OAST n'a été obtenu.

**Pourquoi le statut est partiel.** Le vecteur est identifié, mais l'exfiltration ou l'accès à une ressource interne n'est pas prouvé. Le score 5.4 décrit un scénario potentiel.

**Action de confirmation.** Utiliser Burp Collaborator, Caido ou un listener contrôlé ; tester une URL externe et une URL interne ; vérifier les logs serveur. Sans callback, conserver le statut partiel.

#### F19 — Coupon prévisible accepté

| | |
|---|---|
| **Sévérité** | Moyen — CVSS 4.3 |
| **Vecteur** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| **CWE** | CWE-340, CWE-639 |
| **Référentiels** | A06 ; API6 ; ASVS V2.3, V11.5 ; WSTG-BUSL-01 |
| **Preuves** | Captures Burp du code dérivé accepté (`discount: 10`), du panier et du code témoin rejeté |

**Constat.** Le code dérivé de `DEC26-10`, `l}6D#hz3Tq`, est accepté par `PUT /rest/basket/6/coupon/l%7D6D%23hz3Tq` et retourne `200` avec `discount: 10`. Le GET du panier confirme que le coupon est enregistré. Un code voisin modifié retourne `404`.

**Limite.** L'application de la remise est démontrée ; une commande finalisée avec cette remise et une perte financière ne le sont pas. Les anciens essais avec `l$G<-hz3Tq` étaient invalides et ne doivent pas être utilisés comme preuve négative.

**Suite.** Documenter dans le rapport comment la règle `DEC26-10` a été obtenue et conserver les captures du coupon accepté et du témoin négatif.

### 5.5 Contrôles négatifs

| Contrôle | Résultat | Preuve |
|---|---|---|
| Méthode HTTP TRACE | `200` avec le HTML de la page d'accueil, marqueur non reflété | `R3_08_trace.txt`, capture Caido propre du 13 décembre |
| XSS stocké via `/api/Feedbacks/` | Commentaire stocké vide (`comment: ""`), pas de XSS via ce vecteur | `R2_02_stockage_commentaire_xss.txt` |
| Réinitialisation sur comptes auditeurs | Aucun compte auditeur n'a de réponse de sécurité configurée | `T12_reinitialisation_mot_de_passe.txt` |

Ces résultats positifs ne couvrent que les vecteurs testés ; les autres surfaces de saisie (champs de profil, panier, commentaires) restent à tester au navigateur.

---

## 6. Plan de remédiation

### 6.1 Principes

- **P1 (7 jours)** : risque critique, correction avant toute mise en production.
- **P2 (30 jours)** : risque élevé ou moyen à impact direct sur les données ou l'argent.
- **P3 (90 jours)** : durcissement, configuration, amélioration continue.
- Chaque correction est vérifiée par un **re-test** avec la requête et la réponse témoins du journal.

### 6.2 P1 — Immédiat (7 jours)

| ID | Vulnérabilité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|
| F01 | SQLi d'authentification | Requêtes paramétrées sur le login ; suppression de la concaténation ; tests de non-régression | Développement / API | 2026-12-17 | `' OR 1=1--` → `401`, aucun jeton admin |
| F12 | Reset par réponse devinable | Reset par jeton à usage unique, rate-limiting, notification, suppression des questions | Développement / Produit | 2026-12-17 | Réponse fausse rejetée ; aucun changement de mot de passe |
| F13 | Question divulguée | Ne plus exposer la question avant authentification | Développement / Produit | 2026-12-17 | `GET /security-question` → `401/404` |
| F03 | JWT `alg=none` | Liste blanche d'algorithmes, vérification de signature | Développement / API | 2026-12-17 | Jeton `none` → `401/403` |

### 6.3 P2 — Court terme (30 jours)

| ID | Vulnérabilité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|
| F05 | BOLA/BFLA | Autorisation objet et fonctionnelle ; `/api/Users` admin only | Développement / API | 2027-01-09 | A ne lit pas B ; client ne liste pas les comptes |
| F06 | BOLA écriture | Contrôle de propriété sur `BasketItems` | Développement / API | 2027-01-09 | `PUT` sur item de B → `403` |
| F07 | Mass assignment | Liste blanche des champs ; rôle forcé | Développement / API | 2027-01-09 | `role=admin` ignoré |
| F10 | XXE | Désactiver DTD/entités ; supprimer l'endpoint | Développement / API | 2027-01-09 | XML → aucune donnée de fichier |
| F02 | SQLi recherche (partiel) | Paramétrer `q` ; valider ; erreurs génériques | Développement / API | 2027-01-09 | UNION sans extraction ; erreur générique |
| F11 | SSRF (partiel) | Allowlist, blocage RFC 1918/localhost, parseur strict | Développement / API | 2027-01-09 | Callback interne bloqué |

### 6.4 P3 — Planifié (90 jours)

| ID | Vulnérabilité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|
| F04 | Jeton après logout | Révocation `jti`, jetons courts | Développement / API | 2027-03-10 | Ancien jeton → `401` |
| F08 | Mot de passe faible | Politique serveur, MFA | Développement / Produit | 2027-03-10 | `1` rejeté |
| F09 | Rate-limiting | Limitation par compte/IP, verrouillage | Développement / Plateforme | 2027-03-10 | Rafale → `429` |
| F14 | CORS wildcard | Allowlist d'origines | Plateforme / API | 2027-03-10 | Pas de `*` avec credentials |
| F15 | En-têtes manquants | HSTS, CSP, Referrer-Policy, COOP/CORP | Plateforme / API | 2027-03-10 | En-têtes présents |
| F16 | Erreurs détaillées | Gestionnaire centralisé | Développement / API | 2027-03-10 | Réponse générique |
| F17 | Endpoints publics | Restriction/suppression | Plateforme / API | 2027-03-10 | `401/403` |
| F18 | Logique panier | Validation métier | Développement / Produit | 2027-03-10 | Quantité négative rejetée |
| F19 | Coupon prévisible | Générer les codes avec CSPRNG et contrôler usage/éligibilité | Développement / Produit | 2027-03-10 | Code dérivé refusé après correction ; coupon valide contrôlé côté serveur |

### 6.5 Quick wins et corrections structurelles

**Quick wins (moins d'une journée)** :

- ajouter HSTS, CSP, Referrer-Policy, COOP/CORP ;
- restreindre `/api/Users` aux administrateurs ;
- rejeter `alg=none` ;
- supprimer les questions de sécurité ;
- désactiver le listing `/ftp/` et l'accès anonyme aux logs/métriques ;
- ajouter un rate-limit de base sur le login et le reset.

**Corrections structurelles (plusieurs sprints)** :

- centraliser l'autorisation objet/fonction dans un middleware ;
- paramétrer toutes les requêtes SQL et revoir la couche d'accès aux données ;
- introduire des tests d'autorisation A/B dans la CI ;
- mettre en place une gestion centralisée des erreurs et des logs ;
- instaurer une revue de code sécurisée et un scan SCA/SAST.

### 6.6 Indicateurs de suivi

| Indicateur | Cible |
|---|---|
| Taux de correction des P1 | 100 % sous 7 jours |
| Taux de correction des P2 | 100 % sous 30 jours |
| Taux de régression après re-test | 0 % |
| Couverture des tests d'autorisation A/B | 100 % des endpoints critiques |
| Délai moyen de correction | En baisse sur chaque cycle |

---

## 7. Conformité et gouvernance

### 7.1 OWASP Top 10:2025

Les constats confirmés couvrent **A01, A02, A05, A06, A07 et A10**. Les catégories **A03 (Software Supply Chain Failures)**, **A04 (Cryptographic Failures)**, **A08 (Software and Data Integrity Failures)** et **A09 (Security Logging and Alerting Failures)** n'ont pas été testées de manière dédiée. Elles doivent figurer dans un audit ultérieur (SCA/SBOM, revue TLS et gestion des secrets, intégrité des artefacts, journalisation et alerting).

### 7.2 OWASP API Security Top 10:2023

Les constats confirmés couvrent **API1, API2, API3, API4, API5, API6, API8 et API9**. **API7 (SSRF)** est partiel. **API10 (Unsafe Consumption of APIs)** n'a pas été testé (pas d'appels sortants vers des API tierces dans le périmètre).

### 7.3 ASVS 5.0

| Chapitre | Exigences vérifiées | Constats |
|---|---|---|
| V1 Encoding and Sanitization | V1.2, V1.3 | F01, F02, F10, F11 |
| V2 Validation and Business Logic | V2.3, V2.4 | F09, F18, F19 |
| V3 Web Frontend Security | V3.4, V3.5 | F14, F15 |
| V5 File Handling | V5.2 | F10 |
| V6 Authentication | V6.2, V6.3, V6.4 | F01, F08, F09, F12, F13 |
| V7 Session Management | V7.4 | F04 |
| V8 Authorization | V8.2, V8.3 | F05, F06, F07 |
| V9 Self-contained Tokens | V9.1 | F03 |
| V13 Configuration | V13.4 | F17 |
| V15 Secure Coding and Architecture | V15.3 | F07 |
| V16 Security Logging and Error Handling | V16.5 | F16 |

### 7.4 ISO/IEC 27001:2022, RGPD et PCI DSS

| Constat | ISO 27001:2022 | RGPD | PCI DSS v4.0.1 |
|---|---|---|---|
| F01, F02, F10 | A.8.28, A.8.29 | Art. 32 | 6.2.4 |
| F05, F06, F07 | A.8.26, A.8.28 | Art. 32 | 6.2.4 |
| F03, F04, F08, F09, F12, F13 | A.8.28, A.8.29 | Art. 32 | 8.3 |
| F14, F15, F16, F17 | A.8.9, A.8.28 | Art. 32 | 6.2.4 |
| F18, F19 | A.8.26, A.8.28 | Art. 25, Art. 32 | 6.2.4 |

**Lecture** : ces mappings sont indicatifs. Ils ne constituent pas une certification de conformité et doivent être validés par l'équipe conformité de l'organisation. L'audit technique alimente une démarche de gestion des risques ; il ne remplace ni un audit ISO, ni une analyse de conformité RGPD, ni une certification PCI DSS.

---

## 8. Limites de l'audit et angles morts

### 8.1 Constats non finalisés

- **F02** : les erreurs SQL sont démontrées, mais l'extraction UNION n'est pas obtenue. Le constat est partiel et son score de 7.5 est potentiel.
- **F11** : le vecteur SSRF est identifié, mais aucun callback n'a été observé. Le constat est partiel.
- **F19** : le code dérivé `l}6D#hz3Tq` a été accepté avec une remise de 10 % ; joindre les captures GUI et décrire l'origine du motif.

### 8.2 Preuves et outils

- Plusieurs constats Juice Shop s'appuient sur des fichiers HTTP bruts produits par les scripts; les captures GUI reçues sont rapportées séparément en annexe H. Tous les tests n'ont pas été rejoués dans les deux outils.
- Aucun OAST n'a été utilisé pour F11 ; un listener local n'a pas suffi.
- Certaines preuves T05 contiennent un cookie résiduel de la session administrateur. Les preuves R2_08, R3_06 et R2_10 ont été produites avec des sessions propres, mais le rejeu GUI doit confirmer avec deux profils distincts.
- Le lab n'était pas disponible le 10 décembre 2026 (Docker arrêté, port 3000 fermé) : les preuves n'ont pas pu être rejouées ce jour-là.

### 8.3 Périmètre

- **crAPI** a fait l'objet d'une campagne limitée : CAPI-01 est rapporté comme BOLA confirmé selon la comparaison A/B fournie; le test de validation JWT est un contrôle négatif; le changement de numéro reste partiel. Mass assignment, rate limiting, SSRF et couverture exhaustive des endpoints n'ont pas été testés. Voir `audit/crapi/journal_crapi.md` et `audit/crapi/findings/`.
- **Tests client-side** : le XSS stocké via les commentaires est négatif, mais les autres surfaces (profil, panier, champs de recherche) n'ont pas été exhaustivement testées au navigateur.
- **Tests de déni de service**, d'ingénierie sociale et d'exploitation physique : exclus.
- **Tests de composants tiers** (SCA/SBOM) et de cryptographie (TLS, secrets) : non couverts.
- **Re-test après remédiation** : non réalisé.

### 8.4 Perspectives

1. Finaliser F02 et F11 avec le lab ; conserver F10 comme non reproduit dans le runtime actuel.
2. Vérifier les identités A/B de CAPI-01 et compléter le témoin A/B du changement de numéro.
3. Tester le mass assignment crAPI avec un champ/documenté et un objet jetable, puis le rate limiting contrôlé.
4. Intégrer des tests d'autorisation A/B dans la CI et faire une revue des secrets.
5. Rejouer l'audit après remédiation et produire un rapport de clôture.

---

## 9. Conclusion

L'audit de Juice Shop v20.5.0 met en évidence **16 vulnérabilités confirmées**, dont **2 critiques** et **1 élevée**, sur un périmètre volontairement restreint. Les deux risques majeurs sont un **contournement d'authentification par injection SQL** (F01) et une **réinitialisation de mot de passe par réponse devinable** (F12) : tous deux permettent une prise de contrôle de compte sans authentification. Le **JWT `alg=none`** (F03) et le **contrôle d'accès défaillant** (F05/F06) aggravent le risque en donnant accès à l'annuaire et aux données d'autres utilisateurs.

Les constats de configuration (F14–F17) et de logique métier (F18) sont moins sévères mais révèlent une maturité de sécurité insuffisante : erreurs détaillées, endpoints publics, absence d'en-têtes, CORS permissif, quantités négatives. Les corrections correspondantes sont souvent simples et peuvent être planifiées à court terme.

La campagne crAPI ajoute un constat BOLA distinct, CAPI-01, et des contrôles négatifs sur validation JWT et accès au changement de téléphone. Elle ne modifie pas le décompte F01–F20. Le **WSTG** guide les tests, l'**ASVS** fournit les exigences, le **Top 10** et l'**API Top 10** classifient les risques, et **CVSS** priorise les corrections. Burp Suite et Caido apportent l'interception et le rejeu ; les scripts Python soutiennent la reproductibilité des tests Juice Shop.

Enfin, l'audit reste **honnête sur ses limites** : F02, F10 et F11 restent partiels ou à réconcilier dans le runtime GUI, et le re-test après remédiation n'a pas été réalisé. F19 est confirmé par le coupon dérivé accepté. Pour F10, une ancienne preuve brute et le rejeu Burp actuel donnent des réponses différentes ; les environnements doivent être réconciliés. Ces points constituent la feuille de route des prochaines étapes, détaillée dans `RESTE_A_FAIRE.md`.

---

## 10. Annexes

### Annexe A — Index des preuves principales (sélection)

| Preuve | Objet | Constat |
|---|---|---|
| `T01_en_tetes_page_d_accueil.txt` | En-têtes de la page d'accueil | F15 |
| `T01_en_tetes_api_produits.txt` | En-têtes de l'API produits | F15 |
| `T02_mass_assignment_role_admin.txt` | Rôle admin à l'inscription | F07 |
| `T02_inscription_mot_de_passe_faible.txt` | Mot de passe `1` accepté | F08 |
| `T03_limitation_des_tentatives.txt` | 15 échecs sans 429 | F09 |
| `T03_question_secrete_d_un_tiers.txt` | Question de sécurité divulguée | F13 |
| `T04_reutilisation_du_jeton_apres_logout.txt` | Jeton après logout | F04 |
| `T05_bola_panier_d_un_autre_utilisateur.txt` | Panier de B lu par A | F05 |
| `T05_bola_lecture_article_panier.txt` | Item de B lu par A | F05 |
| `T05_bola_fiche_utilisateur.txt` | Fiche de B lue par A | F05 |
| `T05_bfla_liste_des_utilisateurs.txt` | Annuaire listé par A | F05 |
| `T06_contournement_authentification.txt` | Login SQLi → admin | F01 |
| `T06_temoin_authentification.txt` | Témoin login → 401 | F01 |
| `T06_erreur_sql_recherche.txt` | Recherche SQL | F02 |
| `T06_injection_booleenne_vrai.txt` | Booléen vrai → 500 | F02 |
| `T06_injection_booleenne_faux.txt` | Booléen faux → 500 | F02 |
| `T08_listing_repertoire_ftp.txt` | Listing `/ftp/` | F17 |
| `T08_journaux_exposes.txt` | `/support/logs` | F17 |
| `T09_upload_xml_avec_entite_externe.txt` | XXE `/etc/passwd` | F10 |
| `T11_cors_api_publique.txt` | CORS `*` | F14 |
| `T11_erreur_500_commandes.txt` | Erreur 500 détaillée | F16 |
| `T11_erreur_json_malforme.txt` | Erreur JSON détaillée | F16 |
| `BURP_2026-12-13_F16_json_malforme.txt` | Cas B Burp : JSON malformé, `500` et chemin interne | F16 |
| `T11_endpoint_metrics.txt` | `/metrics` | F17 |
| `T11_documentation_api.txt` | `/api-docs` | F17 |
| `T12_quantite_negative.txt` | Quantité `-5` | F18 |
| `T12_commande_panier_vide.txt` | Commande panier vide | F18 |
| `R2_02_stockage_commentaire_xss.txt` | XSS stocké — négatif | F20 |
| `R2_03_coupon_valide.txt` | Coupon — code invalide | F19 |
| `R2_04_reinitialisation_mdp.txt` | Reset jim + 20 essais | F12 |
| `R2_05_sqli_union_recherche.txt` | UNION — 500 | F02 |
| `R2_06_ssrf_listener.txt` | SSRF — aucun hit | F11 |
| `R2_07_jwt_alg_none.txt` | JWT `none` → 200 | F03 |
| `R2_08_bola_panier_tiers.txt` | BOLA écriture | F06 |
| `R2_09_methode_trace.txt` | TRACE — négatif | F20 |
| `R2_10_jeton_apres_logout.txt` | Jeton + BFLA | F04/F05 |
| `R3_02_sqli_union_users.txt` | UNION — 0 ligne | F02 |
| `R3_03_coupon_z85.txt` | Coupon — null | F19 |
| `R3_04_ssrf_url_utilisateur.txt` | SSRF — 302 | F11 |
| `R3_05_jwt_alg_none.txt` | JWT `none` → 200 | F03 |
| `R3_06_bola_item_panier.txt` | BOLA écriture | F06 |
| `R3_07_reset_password_jim.txt` | Reset jim | F12/F13 |
| `R3_08_trace.txt` | TRACE — négatif | F20 |
| `BURP_2026-12-13_F20_TRACE.txt` | TRACE Burp — marqueur non reflété (transcription) | F20 |

### Annexe B — Vecteurs CVSS et scores

| ID | Vecteur | Score | Sévérité |
|---|---|---:|---|
| F01 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critique |
| F12 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | Critique |
| F03 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` | 8.2 | Élevé |
| F02 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | Élevé (potentiel) |
| F05 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | Moyen |
| F07 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen |
| F08 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen |
| F09 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen |
| F10 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | Moyen |
| F04 | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` | 5.4 | Moyen |
| F11 | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L` | 5.4 | Moyen (partiel) |
| F13 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen |
| F14 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen |
| F15 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen |
| F16 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen |
| F17 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen |
| F06 | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen |
| F18 | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen |
| F19 | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen |

### Annexe C — Extraits de requêtes et réponses

**F01 — login SQLi**

```http
POST /rest/user/login HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json

{"email":"' OR 1=1--","password":"x"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"authentication":{"token":"eyJ0eXAiOiJKV1Qi...","bid":1,"umail":"admin@juice-sh.op"}}
```

**F10 — XXE**

```http
POST /file-upload HTTP/1.1
Content-Type: multipart/form-data; boundary=...

--boundary
Content-Disposition: form-data; name="file"; filename="xxe.xml"
Content-Type: text/xml

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<root>&xxe;</root>
--boundary--
```

```http
HTTP/1.1 410 Gone
Content-Type: text/html

<title>Error: B2B customer complaints ... root:x:0:0:root:/root:/bin/bash ...</title>
```

**F12 — reset jim**

```http
POST /rest/user/reset-password HTTP/1.1
Content-Type: application/json

{"email":"jim@juice-sh.op","answer":"Samuel","new":"NewPass!2026","repeat":"NewPass!2026"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"user":{"id":2,"email":"jim@juice-sh.op","password":"8bec...","updatedAt":"..."}}
```

> Les réponses sont volontairement abrégées ; les fichiers complets sont dans `audit/evidence/`. Les jetons et hachages affichés sont ceux du laboratoire, jamais des secrets réels.

### Annexe D — Journal de test

Le journal consolidé (`audit/journal_tests.md`) contient les 60 résultats de la première passe, les preuves R2/R3, la correspondance constats ↔ preuves et la chronologie. Il constitue la pièce justificative de l'audit.

### Annexe E — Autorisation de test

Le modèle `templates/autorisation_test.md` doit être complété et signé avant la soutenance. Il précise la cible, la période, les techniques autorisées, les limites et les signatures.

### Annexe F — Glossaire

| Terme | Définition |
|---|---|
| **ASVS** | Application Security Verification Standard (OWASP) |
| **BOLA** | Broken Object Level Authorization |
| **BFLA** | Broken Function Level Authorization |
| **CSP** | Content Security Policy |
| **CVSS** | Common Vulnerability Scoring System |
| **JWT** | JSON Web Token |
| **OAST** | Out-of-band Application Security Testing |
| **SSRF** | Server-Side Request Forgery |
| **WSTG** | Web Security Testing Guide (OWASP) |
| **XXE** | XML External Entity |

### Annexe G — Références

- OWASP Top 10:2025 — https://owasp.org/Top10/
- OWASP API Security Top 10:2023 — https://owasp.org/API-Security/
- OWASP ASVS 5.0 — https://owasp.org/www-project-application-security-verification-standard/
- OWASP WSTG 4.2 — https://owasp.org/www-project-web-security-testing-guide/
- CVSS v3.1 — https://www.first.org/cvss/v3-1/
- OWASP Juice Shop — https://owasp.org/www-project-juice-shop/
- PortSwigger Burp Suite — https://portswigger.net/burp
- Caido — https://caido.io/
- ISO/IEC 27001:2022 — https://www.iso.org/standard/27001
- RGPD — https://eur-lex.europa.eu/eli/reg/2016/679/oj
- PCI DSS v4.0.1 — https://www.pcisecuritystandards.org/

### Annexe H — Sélection de captures GUI expurgées

Les captures ci-dessous sont des captures authentiques de Caido. Les copies publiables masquent les jetons et, lorsque nécessaire, les données personnelles. Les originaux de travail suffixés `_A_MASQUER` restent hors du dépôt public. Les échanges HTTP détaillés et les limites de chaque essai figurent dans `audit/evidence/`, `audit/journal_tests.md` et `audit/crapi/journal_crapi.md`.

#### F01 — Contournement de la connexion

La capture montre la requête de connexion et le statut `200`; le jeton et l'adresse de réponse sont masqués.

![F01 — échange expurgé](../captures/capture_F01_login_sqli_redacted.jpg)

#### F18 — Quantité négative dans le panier

L'interface reflète la quantité `-5` après acceptation par l'API. Le checkout et ses limites sont détaillés dans la fiche F18.

![F18 — quantité négative affichée dans le panier](../captures/capture_F18_negative_quantity_ui.jpg)

#### F20 — Contrôle négatif TRACE

La méthode reçoit `200` et la page d'accueil; la valeur du marqueur et l'adresse de test sont masquées. Le marqueur n'est pas reflété dans le contenu.

![F20 — TRACE non réflexif](../captures/capture_F20_TRACE_caido_clean_redacted.jpg)

#### CAPI-01 — Accès intercompte à la localisation d'un véhicule

Le témoin du propriétaire B et la requête du compte A utilisent le même identifiant de véhicule et reçoivent tous deux `200`. Les Bearer, coordonnées et données d'identité sont masqués. La conclusion repose aussi sur l'association A/B déclarée par l'auditeur, rappelée dans la fiche CAPI-01.

![CAPI-01 — témoin du compte propriétaire](../captures/capture_crapi_vehicle_location_B_witness_redacted.jpg)

![CAPI-01 — compte A accédant au même véhicule](../captures/capture_crapi_vehicle_location_A_reads_B_redacted.jpg)

---

## Signature

| | |
|---|---|
| **Auditeurs** | Chafiq Boulghallat et KPADENOU Kossi Roland |
| **Date** | 13 décembre 2026 |
| **Signature** | __________________________ |

*Rapport établi dans le cadre pédagogique du module « Cybersécurité et audit de sécurité ». Les tests ont été réalisés sur un laboratoire local isolé ; aucune donnée de production n'a été consultée.*
