# Dossier théorique

## Audit de sécurité des applications web et API avec Caido et Burp Suite

**Module « Cybersécurité et audit de sécurité » — Sujet I.1**

---

| | |
|---|---|
| **Auteurs** | Chafiq Boulghallat et KPADENOU Kossi Roland |
| **Établissement** | Université Sultan Moulay Slimane — ENSA Béni Mellal, filière IACS |
| **Encadrant** | Pr. Abdelhadi Zinneddine |
| **Année** | 2026–2027 |
| **Version** | 1.2 — 13 décembre 2026 |
| **Cibles** | OWASP Juice Shop v20.5.0 et OWASP crAPI (laboratoires locaux) |

---

## Introduction

La transformation numérique a fait de l'application web le point d'entrée principal de nombreuses organisations. Portails clients, API mobiles, back-offices, services de paiement : les surfaces exposées se multiplient, tandis que les équipes de développement doivent livrer toujours plus vite. Dans ce contexte, l'audit de sécurité applicative n'est plus une option : c'est une activité de contrôle, de réduction du risque et de confiance.

Ce dossier théorique prépare et accompagne l'audit pratique réalisé sur **OWASP Juice Shop v20.5.0**. Il présente les concepts, les outils, les méthodologies et le cadre de gouvernance nécessaires pour comprendre la démarche. Il ne remplace pas le rapport d'audit (`rapport/rapport_audit.md`), qui contient les constats et les preuves ; il en fournit le socle intellectuel.

Le fil conducteur est le suivant : **un audit n'est pas une collection de vulnérabilités, c'est un processus de décision**. Il faut délimiter un périmètre, choisir des référentiels, tester de manière reproductible, qualifier le risque, convaincre, corriger et vérifier. Caido et Burp Suite sont des instruments au service de ce processus ; ils ne le remplacent pas.

---

## Chapitre 1 — Enjeux de la sécurité applicative

### 1.1 Le logiciel comme surface d'attaque

Une application web moderne est un assemblage de composants : navigateur, frontend JavaScript, API, serveur applicatif, base de données, services tiers, conteneurs, chaîne CI/CD. Chaque composant peut introduire une faiblesse :

- **frontend** : XSS, dépendances compromises, stockage de jetons dans `localStorage` ;
- **API** : BOLA/BFLA, mass assignment, absence de validation, rate-limiting insuffisant ;
- **serveur** : injection SQL, XXE, SSRF, erreurs détaillées, mauvaises configurations ;
- **données** : secrets en clair, hachages faibles, sauvegardes exposées ;
- **chaîne de livraison** : dépendances vulnérables, artefacts non signés, secrets dans le code.

L'OWASP Top 10:2025 reflète cette diversité : contrôle d'accès, configuration, chaîne d'approvisionnement, cryptographie, injection, conception, authentification, intégrité, journalisation, gestion des exceptions.

### 1.2 Coût et impact des violations

Une violation de sécurité a plusieurs coûts :

- **coût direct** : investigation, notification, remédiation, interruption de service ;
- **coût réglementaire** : sanctions RGPD, obligations sectorielles (PCI DSS, NIS2, DORA) ;
- **coût de réputation** : perte de confiance, attrition client, couverture médiatique ;
- **coût juridique** : contentieux, responsabilité des dirigeants ;
- **coût stratégique** : retard de mise sur le marché, perte d'avantages concurrentiels.

Les violations par **injection** et **contrôle d'accès** restent parmi les plus fréquentes et les plus coûteuses. Elles sont souvent exploitables sans authentification (F01) ou avec un simple compte client (F05).

### 1.3 Pourquoi auditer ?

L'audit poursuit plusieurs finalités complémentaires :

1. **Évaluer** : identifier les faiblesses réelles, pas seulement les alertes d'un scanner.
2. **Prioriser** : distinguer le critique exploitable du bruit de fond.
3. **Prouver** : documenter les constats avec des preuves reproductibles.
4. **Corriger** : proposer des mesures adaptées au contexte.
5. **Vérifier** : re-tester après correction.
6. **Gouverner** : alimenter les comités des risques, la conformité et la direction.

### 1.4 Audit, pentest, assessment

| Terme | Objectif | Profondeur | Livrable |
|---|---|---|---|
| **Audit** | Vérifier la conformité à un référentiel et l'efficacité des contrôles | Large, souvent documentaire + technique | Rapport d'audit, grille de conformité |
| **Pentest** | Simuler une attaque réelle pour mesurer l'exploitabilité | Profond, orienté scénario d'attaque | Rapport de pentest, preuves d'exploitation |
| **Assessment** | Évaluer le niveau de sécurité sans nécessairement exploiter | Variable | Score de maturité, recommandations |
| **Bug bounty** | Détection continue par des chercheurs externes | Variable, périmètre défini | Rapports de vulnérabilités |

Dans ce projet, l'activité est un **audit technique avec composante pentest** : les vulnérabilités sont reproduites et exploitées dans un laboratoire, mais le livrable est structuré comme un audit (périmètre, référentiels, conformité, plan de remédiation).

---

## Chapitre 2 — Concepts fondamentaux

### 2.1 Actifs, menaces, vulnérabilités, risques

- **Actif** : ce qui a de la valeur (données clients, disponibilité du service, réputation, propriété intellectuelle).
- **Menace** : ce qui peut nuire (attaquant externe, insider, malware, erreur humaine).
- **Vulnérabilité** : une faiblesse exploitable (injection SQL, contrôle d'accès manquant).
- **Risque** : la combinaison d'une menace, d'une vulnérabilité et d'un impact. Le risque se mesure souvent par `Risque = Probabilité × Impact`.

Un constat technique n'est pas un risque en soi. Une injection SQL critique sur un service interne non exposé n'a pas le même risque qu'une injection sur un portail public. L'auditeur doit replacer chaque constat dans son contexte métier.

### 2.2 Modèle de menace

Le modèle de menace répond à quatre questions :

1. **Qu'est-ce qui est précieux ?** (données, fonctions, disponibilité)
2. **Qui pourrait l'attaquer ?** (non authentifié, client, administrateur, insider)
3. **Comment ?** (surface, vecteur, technique)
4. **Quel impact ?** (confidentialité, intégrité, disponibilité, conformité)

Pour Juice Shop, le modèle est simple : l'application est publique, les comptes clients sont autonomes, l'administrateur dispose de fonctions sensibles. Les attaquants pertinents sont le **non authentifié** (F01, F03, F12), le **client authentifié** (F05, F06, F10) et l'**insider** (F17).

### 2.3 Familles de tests

| Famille | Principe | Forces | Limites |
|---|---|---|---|
| **SAST** | Analyse statique du code | Détection précoce, couverture du code | Faux positifs, ne voit pas l'exécution |
| **SCA** | Analyse des dépendances | Détecte les composants vulnérables | Ne voit pas la logique métier |
| **DAST** | Analyse dynamique de l'application en exécution | Voit le comportement réel | Couverture limitée, faux positifs |
| **IAST** | Instrumentation à l'exécution | Précision, contexte | Nécessite l'instrumentation |
| **Tests manuels** | Raisonnement de l'auditeur | Logique métier, chaînes d'attaque | Coût, dépend de l'expertise |
| **Revue de configuration** | Vérification des paramètres | Rapide, efficace | Ne couvre pas le code |

Un audit mature combine plusieurs familles. Le projet se concentre sur le **DAST manuel** et des **scripts reproductibles**, avec une revue de configuration.

### 2.4 Boîte noire, grise, blanche

- **Boîte noire** : l'auditeur ne connaît pas l'application ; il explore comme un attaquant.
- **Boîte grise** : il dispose d'informations partielles (comptes, documentation, architecture).
- **Boîte blanche** : il a accès au code, aux schémas, aux secrets de test.

Le projet est en **boîte grise** : les comptes de test et l'architecture sont connus, mais le code de production n'est pas audité ligne par ligne. Ce choix équilibre réalisme et efficacité.

### 2.5 Défense en profondeur

La défense en profondeur empile plusieurs contrôles indépendants :

1. **Validation** des entrées ;
2. **Paramétrage** des requêtes ;
3. **Encodage** des sorties ;
4. **Autorisation** objet et fonctionnelle ;
5. **Authentification** forte ;
6. **Session** courte et révocable ;
7. **Configuration** durcie ;
8. **Journalisation** et alerting ;
9. **Tests** continus.

Un seul contrôle ne suffit pas. Par exemple, F01 est une injection SQL ; même avec des requêtes paramétrées, il faut aussi limiter les privilèges de la base, journaliser les erreurs et tester la non-régression.

### 2.6 Principe du moindre privilège

Chaque composant doit disposer du minimum de droits nécessaires :

- le compte de base de données ne doit pas être `root` ;
- le processus applicatif ne doit pas lire `/etc/passwd` (F10) ;
- un client ne doit pas lire l'annuaire (F05) ;
- un jeton ne doit pas contenir de secrets (F03) ;
- un endpoint de debug ne doit pas être exposé (F17).

### 2.7 Surface d'attaque et surface exposée

La **surface d'attaque** est l'ensemble des points d'entrée exploitables. La **surface exposée** est ce qui est réellement accessible depuis Internet. Un endpoint de debug accessible publiquement (F17) augmente la surface exposée ; un endpoint interne non routé peut rester une surface d'attaque latente.

---

## Chapitre 3 — Fondamentaux HTTP, web et API

Un auditeur qui ne maîtrise pas le protocole ne peut pas interpréter ce que le proxy lui montre. Ce chapitre fixe les notions indispensables pour lire une requête, comprendre une API et reconnaître les mécanismes d'authentification.

### 3.1 Le dialogue HTTP

Une transaction HTTP se compose d'une requête et d'une réponse. La requête contient une méthode, un chemin, une version, des en-têtes et parfois un corps :

```http
POST /rest/user/login HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json
Content-Length: 42

{"email":"user@example.com","password":"secret"}
```

La réponse contient un statut, des en-têtes et un corps :

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"authentication":{"token":"eyJ..."}}
```

Les méthodes ont une sémantique :

| Méthode | Usage | Sûre ? | Idempotente ? |
|---|---|---|---|
| `GET` | Lire une ressource | Oui | Oui |
| `POST` | Créer une ressource, déclencher une action | Non | Non |
| `PUT` | Remplacer une ressource | Non | Oui |
| `PATCH` | Modifier partiellement | Non | Non (en général) |
| `DELETE` | Supprimer | Non | Oui |
| `HEAD` | Lire les en-têtes | Oui | Oui |
| `OPTIONS` | Décrire les options de communication | Oui | Oui |

Cette sémantique n'est pas toujours respectée : Juice Shop utilise `POST /rest/user/login` pour authentifier et `PUT /rest/basket/:id/coupon/:code` pour appliquer un coupon. L'auditeur doit observer le comportement réel, pas seulement la méthode.

Les codes de statut se lisent par famille :

- **2xx** : succès (`200 OK`, `201 Created`, `204 No Content`) ;
- **3xx** : redirection (`301`, `302`, `304`) ;
- **4xx** : erreur du client (`400`, `401`, `403`, `404`, `410`, `429`) ;
- **5xx** : erreur du serveur (`500`, `502`, `503`).

Une erreur `401` signifie « non authentifié » ; `403`, « authentifié mais interdit ». Confondre les deux masque souvent un défaut d'autorisation. De même, un `500` n'est pas une preuve d'exploitation : c'est un signal à investiguer.

### 3.2 REST et API JSON

Une API REST expose des ressources identifiées par des URI et manipulées par les méthodes HTTP. Elle est en général sans état : chaque requête porte ses propres informations d'authentification. Les échanges se font souvent en JSON.

Juice Shop expose deux familles de routes :

- `/rest/...` : routes historiques, parfois orientées action (`/rest/user/login`, `/rest/user/reset-password`) ;
- `/api/...` : routes orientées ressource (`/api/Users`, `/api/BasketItems`, `/api/Feedbacks`).

Cette dualité est intéressante pour l'audit : les deux familles ne partagent pas toujours les mêmes contrôles. Une autorisation peut être correcte sur `/rest/basket/:id` et absente sur `/api/BasketItems/:id`, ou inversement.

Une API bien conçue documente ses ressources, ses schémas et ses codes d'erreur (OpenAPI, JSON Schema). Une documentation exposée sans authentification (`/api-docs`) devient une aide à l'attaquant : elle révèle les routes, les paramètres et les modèles de données.

### 3.3 Authentification et autorisation

L'**authentification** répond à « qui êtes-vous ? ». L'**autorisation** répond à « avez-vous le droit de faire cela ? ». Les deux sont souvent confondues dans le code :

- vérifier qu'un jeton est valide, c'est de l'authentification ;
- vérifier que l'objet demandé appartient à l'utilisateur, c'est de l'autorisation.

Les facteurs d'authentification sont classés en trois catégories :

1. **connaissance** : mot de passe, code PIN, réponse à une question ;
2. **possession** : téléphone, clé matérielle, application TOTP ;
3. **inhérence** : biométrie.

Le MFA combine au moins deux catégories. Une question de sécurité seule est un facteur de connaissance faible : elle est souvent publique ou devinable. C'est précisément le défaut de F12.

Les sessions peuvent être :

- **stateful** : identifiant de session stocké côté serveur, cookie côté client ;
- **stateless** : jeton signé (JWT) contenant les informations, vérifié à chaque requête.

Le modèle stateless simplifie la montée en charge mais complique la révocation : un JWT reste valide jusqu'à son expiration, sauf mise en place d'une liste de révocation ou de jetons courts. C'est le problème de F04.

### 3.4 JSON Web Token (JWT)

Un JWT est composé de trois segments encodés en base64url et séparés par des points :

```text
header.payload.signature
```

- **header** : algorithme (`alg`) et type (`typ`) ;
- **payload** : claims (`sub`, `iat`, `exp`, `role`, données applicatives) ;
- **signature** : garantie d'intégrité, calculée avec une clé.

Exemple de payload Juice Shop :

```json
{"data":{"id":1,"email":"admin@juice-sh.op","role":"admin"},"iat":1733200000,"exp":1733210000}
```

Les vulnérabilités JWT classiques sont :

| Vulnérabilité | Mécanisme | Exemple |
|---|---|---|
| `alg=none` | Le serveur accepte un jeton non signé | F03 |
| Clé faible | La clé HMAC est devinable | Cassage hors ligne |
| Confusion d'algorithme | Le serveur accepte RS256 puis HS256 avec la clé publique | Usurpation |
| Absence d'`exp` | Le jeton n'expire jamais | Session éternelle |
| Données sensibles | Le payload contient un hash, un secret | F01 |
| Absence de révocation | Le jeton reste valide après logout | F04 |

Un JWT n'est **pas** chiffré : son payload est lisible par quiconque intercepte le jeton. Il ne faut donc jamais y placer de secret, de mot de passe ou de donnée personnelle inutile.

### 3.5 Cookies, same-origin et CORS

Le navigateur applique la **same-origin policy** : un script chargé depuis `https://app.example` ne peut pas lire arbitrairement les réponses d'une autre origine (`https://api.example`, `http://localhost:3000`). Une origine est définie par le schéma, l'hôte et le port.

Le **CORS** (Cross-Origin Resource Sharing) permet d'assouplir cette règle. Le serveur renvoie des en-têtes comme :

```http
Access-Control-Allow-Origin: https://app.example
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST, PUT
```

Un `Access-Control-Allow-Origin: *` autorise toutes les origines. Sans `Allow-Credentials`, le navigateur n'envoie pas les cookies ; avec `Allow-Credentials: true`, le wildcard est interdit par la spécification. Un wildcard reste une mauvaise pratique : il élargit inutilement la surface et peut exposer des données si l'API utilise un autre mécanisme d'authentification (jeton en en-tête, par exemple).

Les cookies de session doivent être marqués `HttpOnly`, `Secure` et `SameSite`. Un cookie sans `HttpOnly` est lisible par un XSS ; un cookie sans `Secure` peut fuiter sur HTTP ; un cookie sans `SameSite` est exposé aux requêtes cross-site.

### 3.6 SPA et surface d'attaque

Juice Shop est une **single-page application** Angular. Le navigateur charge une application JavaScript qui appelle l'API en arrière-plan. Cette architecture a des conséquences pour l'audit :

- les routes de l'API sont visibles dans les outils de développement et dans l'historique du proxy ;
- les jetons sont souvent stockés dans `localStorage` ou un cookie, avec des risques différents ;
- les fichiers JavaScript peuvent contenir des routes, des clés ou des commentaires ;
- les source maps, si elles sont exposées, révèlent le code source ;
- la validation côté client ne protège rien : elle doit être reproduite côté serveur.

L'auditeur doit donc combiner l'exploration de l'interface, l'historique du proxy et la lecture des fichiers statiques. Le proxy reste l'outil central : il montre ce que l'interface envoie réellement, au-delà de ce que l'écran affiche.

---

## Chapitre 4 — Le proxy d'interception

### 3.1 Principe

Un proxy d'interception s'intercale entre le navigateur et le serveur :

```text
Navigateur  ──►  Proxy (Burp / Caido)  ──►  Serveur
     ▲                    │                    │
     └────────────────────┴────────────────────┘
```

Il permet de :

- **voir** les requêtes et réponses HTTP(S) ;
- **intercepter** et modifier avant envoi ;
- **rejouer** une requête avec des variantes ;
- **automatiser** des tests (Intruder, Automate, Workflows) ;
- **comparer** des réponses ;
- **documenter** les constats.

### 3.2 HTTPS et autorité de certification

Pour intercepter HTTPS, le proxy génère des certificats à la volée. Le navigateur doit faire confiance à l'autorité de certification (CA) du proxy :

1. exporter la CA du proxy ;
2. l'importer dans le magasin de certificats du navigateur ou du système ;
3. vérifier que le cadenas reste valide.

Cette opération a des implications de sécurité : la CA du proxy permet de déchiffrer le trafic. Elle doit être protégée, installée dans un profil dédié et retirée après la mission.

### 3.3 Interception, rejeu, automatisation

- **Interception** : modifier une requête en temps réel (ex. changer un `role`, un `id`, un prix).
- **Rejeu** : envoyer la même requête plusieurs fois avec des variantes (Repeater, Replay).
- **Automatisation** : générer des variantes massives (Intruder, Automate) ou des workflows conditionnels.
- **Comparaison** : identifier les différences de réponse (taille, statut, contenu).

### 3.4 Risques et bonnes pratiques

- **Confidentialité** : le proxy voit tout le trafic, y compris les jetons et les données personnelles. Il faut le dédier au test, chiffrer les projets, limiter la conservation.
- **Intégrité** : ne pas modifier les données de production sans autorisation.
- **Traçabilité** : horodater les requêtes, conserver les preuves, anonymiser les captures.
- **Isolation** : utiliser un navigateur et un profil dédiés, jamais le profil personnel.

---

## Chapitre 5 — Caido

### 4.1 Positionnement

**Caido** est une boîte à outils d'audit web moderne, écrite en **Rust**, avec une **interface web**. Elle se positionne comme une alternative légère et rapide à Burp Suite pour les tests manuels. Son interface est plus récente, plus fluide, et son modèle économique est plus accessible aux étudiants.

### 4.2 Architecture

- **Serveur** : `caido-cli` ou application desktop Electron qui embarque le serveur.
- **Interface web** : accessible par défaut sur `http://127.0.0.1:8080`.
- **Déploiement distant** : possible sur un serveur, avec accès par tunnel SSH.
- **Stockage** : projets, collections, historique.

### 4.3 Modules

| Module | Rôle |
|---|---|
| **HTTP/WS History** | Historique du trafic proxifié |
| **Intercept** | Interception et modification avant envoi |
| **Replay** | Rejeu de requêtes modifiées, avec collections |
| **Automate** | Envoi massif de variantes (fuzzing, énumération) |
| **Workflows** | Automatisation par nœuds (passifs, conversion, JavaScript) |
| **Findings** | Documentation des constats (titre, description Markdown, déduplication) |
| **Scope** | Périmètre de test (in-scope / out-of-scope) |
| **Sitemap** | Arborescence des hôtes et chemins |
| **Match & Replace** | Modification automatique à la volée |
| **HTTPQL** | Langage de requête pour filtrer le trafic |
| **Plugins / Assistant IA** | Extension et aide à l'analyse |

### 4.4 Offres

| Offre | Contenu | Public |
|---|---|---|
| **Basic (gratuit)** | 2 projets, 5 workflows, 5 presets de filtres, outils HTTP de base | Découverte, petits projets |
| **Pro** | Projets/workflows/presets illimités, HTTPQL, Assistant IA | Professionnels |
| **Team / Enterprise** | Gestion d'équipe, facturation centralisée, support | Organisations |
| **Student Plan** | Pro offert 1 an sur justificatif | Étudiants |

Les limites exactes évoluent ; il faut vérifier la page officielle au moment du projet.

### 4.5 Avantages et limites

**Avantages** :

- légèreté et rapidité (Rust) ;
- interface web moderne, accessible à distance ;
- Replay et Workflows puissants ;
- Findings natifs, utiles pour le rapport ;
- Student Plan généreux.

**Limites** :

- pas de scanner actif ni de crawler intégré par défaut (plugin Scanner moins avancé que Burp) ;
- le trafic généré par Replay/Automate/Workflows n'apparaît pas toujours dans l'historique ;
- l'offre Basic limite HTTPQL ;
- écosystème plus jeune que Burp.

### 4.6 Utilisation dans le projet

Caido serait utilisé pour :

- intercepter et rejouer les requêtes F01, F03, F05, F06, F10, F12 ;
- consigner les constats dans **Findings** ;
- filtrer l'historique avec HTTPQL (si disponible) ;
- produire des captures GUI.

---

## Chapitre 6 — Burp Suite

### 5.1 Positionnement

**Burp Suite** (PortSwigger) est la référence historique du test d'intrusion web. C'est une application desktop Java qui intègre un proxy et une collection d'outils. Son écosystème (BApp Store, Collaborator, Scanner) en fait un outil complet pour les audits professionnels.

### 5.2 Architecture et outils

| Outil | Rôle | Community | Professional |
|---|---|---|---|
| **Proxy** | Interception HTTP(S) et WebSockets, historique | Oui | Oui |
| **Repeater** | Rejeu manuel de requêtes modifiées | Oui | Oui |
| **Intruder** | Automatisation (brute force, fuzzing) | Bridé | Complet |
| **Decoder** | Encodage/décodage | Oui | Oui |
| **Comparer** | Comparaison de réponses | Oui | Oui |
| **Sequencer** | Analyse de la qualité aléatoire des jetons | Oui | Oui |
| **Target** | Arborescence et périmètre | Oui | Oui |
| **Scanner** | Audit actif et passif | Non | Oui |
| **Collaborator** | Détection hors bande (OAST) | Non | Oui |
| **Extensions** | BApp Store | Limitées | Complet |

### 5.3 Éditions

- **Community** : gratuit, outils manuels, projets temporaires, pas de scanner ni de Collaborator.
- **Professional** : abonnement annuel, scanner, crawler, Collaborator, projets enregistrés, extensions.
- **Enterprise / DAST** : scans automatisés, intégration CI/CD, gestion d'équipe.

### 5.4 Avantages et limites

**Avantages** :

- écosystème le plus riche et le plus documenté ;
- Repeater et Intruder matures ;
- Scanner et Collaborator en Professional ;
- extensions BApp ;
- référence du marché, compétences transférables.

**Limites** :

- Community limité (pas de scanner, pas de Collaborator, pas de sauvegarde de projet) ;
- plus lourd (Java) ;
- coût de Professional ;
- interface dense pour les débutants.

### 5.5 Utilisation dans le projet

Burp Community est utilisé pour :

- intercepter et rejouer les requêtes ;
- construire et décoder les JWT (Decoder) ;
- comparer les réponses ;
- produire les captures GUI.

Pour F11, l'absence de Collaborator en Community est une limite ; un listener local ou Caido peut compenser.

---

## Chapitre 7 — Comparaison et complémentarité

### 6.1 Tableau comparatif

| Critère | Caido | Burp Community | Burp Professional |
|---|---|---|---|
| Coût | Basic gratuit ; Student Plan Pro 1 an | Gratuit | Abonnement annuel |
| Proxy HTTP(S)/WS | Oui | Oui | Oui |
| Rejeu | Replay | Repeater | Repeater |
| Automatisation | Automate + Workflows | Intruder bridé | Intruder complet |
| Scanner | Plugin | Non | Oui |
| Crawler | Plugin | Non | Oui |
| OAST | Non natif | Non | Collaborator |
| Filtrage | HTTPQL (Pro) | Filtres de base | Filtres + recherche |
| Sauvegarde projet | Oui (selon offre) | Non | Oui |
| Extensions | Store de plugins | Limitées | BApp Store |
| Interface | Web, moderne | Desktop, dense | Desktop |
| Performance | Très légère (Rust) | Plus lourde (Java) | Plus lourde |
| Collaboration | Instances partagées | Non | Non |

### 6.2 Quand utiliser l'un ou l'autre ?

- **Caido** : tests manuels rapides, environnement léger, travail à distance, automatisation visuelle, budget limité.
- **Burp** : audits professionnels complets, besoin de scanner/Collaborator, extensions, habitudes de l'industrie.
- **Les deux** : complémentarité. Caido pour l'exploration et les workflows ; Burp pour le scanner et les preuves GUI.

### 6.3 Scénario retenu dans le projet

1. **Reconnaissance** : navigation avec proxy Burp ou Caido, construction de la site map.
2. **Tests manuels** : Repeater/Replay pour F01, F03, F05, F06, F10, F12.
3. **Automatisation** : scripts Python pour la reproductibilité ; Caido Workflows pour des variantes.
4. **Preuves** : fichiers HTTP bruts + captures GUI.
5. **Rapport** : Findings Caido / issues Burp, puis consolidation Markdown.

### 6.4 Ce que le projet démontre

Le projet ne cherche pas à opposer les outils. Il démontre :

- la **complémentarité** entre un outil mature (Burp) et un outil moderne (Caido) ;
- la **nécessité du manuel** : les scanners ne trouvent pas la logique métier (F18) ni les chaînes d'attaque (F01 → F05) ;
- l'**importance de la preuve** : une requête reproductible vaut mieux qu'une alerte ;
- la **dimension méthodologique** : WSTG, ASVS, Top 10, CVSS.

---

## Chapitre 8 — Méthodologies et référentiels

### 7.1 PTES

Le **Penetration Testing Execution Standard** (PTES) structure un test en sept phases :

1. pre-engagement interactions ;
2. intelligence gathering ;
3. threat modeling ;
4. vulnerability analysis ;
5. exploitation ;
6. post-exploitation ;
7. reporting.

PTES est utile pour la planification et la relation client. Il est moins prescriptif que le WSTG sur les tests concrets.

### 7.2 NIST SP 800-115

Le NIST SP 800-115 (« Technical Guide to Information Security Testing and Assessment ») décrit :

- la planification ;
- la découverte ;
- l'attaque ;
- l'analyse post-test ;
- la production du rapport.

Il met l'accent sur la **méthodologie** et la **documentation**, pas sur une liste de payloads.

### 7.3 OWASP WSTG 4.2

Le **Web Security Testing Guide** est la référence pour les tests manuels. Ses catégories principales :

| Catégorie | Exemples |
|---|---|
| INFO | Collecte d'informations, fingerprinting |
| CONF | Configuration, en-têtes, fichiers exposés |
| IDNT | Gestion des identités |
| ATHN | Authentification |
| ATHZ | Autorisation |
| SESS | Sessions |
| INPV | Validation des entrées (SQLi, XSS, XXE, SSRF) |
| ERRH | Gestion des erreurs |
| CRYP | Cryptographie |
| BUSL | Logique métier |
| CLNT | Tests côté client |
| APIT | Tests API |

Le WSTG fournit des **objectifs**, des **techniques** et des **critères de validation**. Il est la colonne vertébrale de la méthodologie du projet.

### 7.4 OWASP ASVS 5.0

L'**Application Security Verification Standard** définit des exigences vérifiables, organisées en chapitres. La version 5.0 (2025) comprend 17 chapitres, dont :

- V1 Encoding and Sanitization ;
- V2 Validation and Business Logic ;
- V3 Web Frontend Security ;
- V4 API and Web Service ;
- V5 File Handling ;
- V6 Authentication ;
- V7 Session Management ;
- V8 Authorization ;
- V9 Self-contained Tokens ;
- V10 OAuth and OIDC ;
- V11 Cryptography ;
- V12 Secure Communication ;
- V13 Configuration ;
- V14 Data Protection ;
- V15 Secure Coding and Architecture ;
- V16 Security Logging and Error Handling ;
- V17 WebRTC.

L'ASVS permet de construire une **grille de conformité** et de choisir un niveau (L1, L2, L3). Dans le projet, les exigences ciblées sont principalement L1/L2.

### 7.5 OWASP Top 10:2025

Le Top 10 est un document de **sensibilisation et de classification**, pas une méthodologie de test. Les catégories 2025 sont :

| Catégorie | Description |
|---|---|
| A01 | Broken Access Control |
| A02 | Security Misconfiguration |
| A03 | Software Supply Chain Failures |
| A04 | Cryptographic Failures |
| A05 | Injection |
| A06 | Insecure Design |
| A07 | Authentication Failures |
| A08 | Software and Data Integrity Failures |
| A09 | Security Logging and Alerting Failures |
| A10 | Mishandling of Exceptional Conditions |

Le Top 10 sert à **communiquer** avec la direction et à **prioriser** les familles de risques.

### 7.6 OWASP API Security Top 10:2023

Les API ont des risques spécifiques :

| Catégorie | Description | Exemple dans le projet |
|---|---|---|
| API1 | BOLA | F05, F06 |
| API2 | Broken Authentication | F01, F03, F04, F08, F09, F12, F13 |
| API3 | Broken Object Property Level Authorization | F07 |
| API4 | Unrestricted Resource Consumption | F09 |
| API5 | BFLA | F05 |
| API6 | Unrestricted Access to Sensitive Business Flows | F18, F19 |
| API7 | SSRF | F11 |
| API8 | Security Misconfiguration | F14, F15, F16 |
| API9 | Improper Inventory Management | F17 |
| API10 | Unsafe Consumption of APIs | Non testé |

### 7.7 CVSS v3.1 et v4.0

Le **CVSS** (Common Vulnerability Scoring System) fournit un score de 0 à 10 et un vecteur. La version 3.1 est encore très utilisée ; la version 4.0 apporte des métriques plus fines (exploitabilité, impact sur les systèmes suivants, etc.).

Les métriques de base v3.1 :

- **AV** (Attack Vector) : Network, Adjacent, Local, Physical ;
- **AC** (Attack Complexity) : Low, High ;
- **PR** (Privileges Required) : None, Low, High ;
- **UI** (User Interaction) : None, Required ;
- **S** (Scope) : Unchanged, Changed ;
- **C/I/A** (Confidentiality, Integrity, Availability) : None, Low, High.

Le score est calculé par une formule officielle. Il ne remplace pas l'analyse d'impact métier : un score de 9.8 sur un lab n'a pas le même impact que sur un service de paiement.

### 7.8 ISO/IEC 27001:2022

L'Annexe A de l'ISO 27001:2022 contient 93 contrôles, dont :

- A.8.8 Gestion des vulnérabilités techniques ;
- A.8.9 Gestion de configuration ;
- A.8.25 Cycle de développement sécurisé ;
- A.8.26 Exigences de sécurité applicative ;
- A.8.28 Codage sécurisé ;
- A.8.29 Tests de sécurité ;
- A.8.15 Journalisation ;
- A.8.16 Surveillance ;
- A.5.35 Revue indépendante.

L'audit alimente le **système de management de la sécurité de l'information** (SMSI) : constats, risques, actions correctives, indicateurs.

### 7.9 RGPD, NIS2, DORA, PCI DSS

- **RGPD** : art. 25 (protection dès la conception), art. 32 (sécurité et tests d'efficacité), art. 33-34 (notification des violations), art. 35 (AIPD).
- **NIS2** : gestion des risques, sécurité de la chaîne d'approvisionnement, tests de résilience.
- **DORA** : résilience opérationnelle numérique, tests de pénétration, gestion des tiers.
- **PCI DSS v4.0.1** : exigence 6 (développement sécurisé), exigence 11.3 (tests d'intrusion), exigence 8 (authentification).

L'audit technique est une **preuve** au service de ces obligations, pas une certification automatique.

---

## Chapitre 9 — Panorama des vulnérabilités web

Ce chapitre présente les familles de vulnérabilités rencontrées dans l'audit. Il ne remplace pas le WSTG, mais il donne à l'auditeur un cadre de raisonnement : quel est le mécanisme, comment le détecter, quel est l'impact, quelle est la parade.

### 9.1 Injection

L'injection consiste à introduire des données dans un interpréteur (SQL, NoSQL, shell, LDAP, XML) de manière à modifier la commande prévue. Le défaut racine est toujours le même : **mélange de code et de données**.

**SQL injection.** Les variantes principales sont :

- **in-band** : le résultat de l'injection est visible dans la réponse (UNION, erreur) ;
- **error-based** : le message d'erreur contient des informations sur la requête ;
- **blind boolean** : la réponse change selon une condition vraie ou fausse ;
- **blind time-based** : la réponse est retardée selon une condition.

Les parades sont :

1. requêtes paramétrées (prepared statements) ;
2. validation du type et du format des entrées ;
3. moindre privilège du compte de base de données ;
4. messages d'erreur génériques ;
5. journalisation et alerting sur les schémas anormaux.

Dans Juice Shop, F01 illustre une injection d'authentification : la charge `' OR 1=1--` neutralise la clause de mot de passe. F02 montre une injection dans la recherche : les erreurs SQL sont déclenchées, mais l'extraction UNION n'a pas été obtenue dans le temps imparti.

**NoSQL injection.** Avec MongoDB, une charge comme `{"$ne": null}` peut contourner un filtre si les objets sont passés directement. La parade est la validation de type et la construction explicite des filtres.

**Injection de commandes.** Lorsqu'une application concatène une entrée dans une commande shell, un `;`, `|` ou `$()` peut exécuter une commande arbitraire. La parade est d'éviter le shell, d'utiliser des API sûres et de valider les entrées.

### 9.2 Cross-Site Scripting (XSS)

Le XSS injecte du JavaScript dans une page vue par un autre utilisateur. Trois variantes :

- **réfléchi** : la charge est renvoyée immédiatement par le serveur (paramètre d'URL) ;
- **stocké** : la charge est enregistrée puis servie à d'autres utilisateurs (commentaire, profil) ;
- **DOM** : le script lit une source non fiable (`location.hash`, `innerHTML`) et l'exécute côté client.

Les impacts vont du vol de session à la défiguration, en passant par le keylogging et le phishing. Les parades sont l'encodage contextuel des sorties, la validation des entrées, une CSP restrictive et l'absence de `innerHTML` sur des données non fiables.

Dans l'audit, F20 est un **contrôle négatif** : le commentaire contenant une charge XSS a été stocké vide (`comment: ""`). Cela ne signifie pas que toutes les surfaces sont protégées ; le test ne couvre qu'un vecteur.

### 9.3 XML External Entity (XXE)

Le XXE exploite un parseur XML qui résout les entités externes déclarées dans une DTD :

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<root>&xxe;</root>
```

Si le parseur est mal configuré, l'entité est remplacée par le contenu du fichier, qui peut être reflété dans la réponse ou provoquer une requête réseau (SSRF via XXE). Les parades sont :

- désactiver les DTD et les entités externes ;
- utiliser un parseur durci (`defusedxml`, options équivalentes) ;
- privilégier JSON ;
- limiter les droits du processus ;
- supprimer les endpoints dépréciés.

F10 illustre un XXE sur `/file-upload` : la réponse `410` contient le contenu de `/etc/passwd`. Le statut `410` ne protège pas : le parseur a déjà résolu l'entité.

### 9.4 Server-Side Request Forgery (SSRF)

La SSRF force le serveur à effectuer une requête vers une destination choisie par l'attaquant. Les cibles typiques sont :

- les services internes (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254` pour les métadonnées cloud) ;
- les fichiers locaux via `file://` ;
- les services d'administration non exposés ;
- les endpoints de diagnostic.

La détection repose souvent sur l'**OAST** (Out-of-band Application Security Testing) : un listener contrôlé reçoit la requête. Sans callback, le constat reste partiel.

Les parades sont une allowlist de domaines, le blocage des adresses privées et des schémas non HTTP, la résolution DNS contrôlée, l'absence de redirections et un réseau segmenté. F11 est partiel : le vecteur est identifié, mais aucun callback n'a été observé.

### 9.5 Contrôle d'accès

Le contrôle d'accès défaillant est la première catégorie de l'OWASP Top 10. Il prend plusieurs formes :

- **IDOR / BOLA** (Broken Object Level Authorization) : l'utilisateur accède à un objet qui ne lui appartient pas en changeant son identifiant ;
- **BFLA** (Broken Function Level Authorization) : l'utilisateur accède à une fonction réservée à un rôle supérieur ;
- **mass assignment** : l'utilisateur modifie des champs protégés (`role`, `isActive`) ;
- **forced browsing** : l'utilisateur devine une route non liée dans l'interface ;
- **élévation horizontale** : accès aux données d'un pair ;
- **élévation verticale** : accès aux fonctions d'administration.

La méthode de test est systématique : construire une **matrice d'autorisation** avec les rôles et les objets, puis vérifier chaque cellule avec des sessions distinctes. Les parades sont l'autorisation côté serveur à chaque requête, la vérification de propriété, la liste blanche des champs et des tests automatisés A/B.

F05 (BOLA + BFLA), F06 (BOLA écriture) et F07 (mass assignment) illustrent cette famille.

### 9.6 Authentification et session

Les défauts d'authentification couvrent :

- mots de passe faibles ou absents de liste de contrôle ;
- absence de rate-limiting (force brute, credential stuffing) ;
- réinitialisation par question de sécurité devinable ;
- divulgation de la question ou de l'existence d'un compte ;
- JWT non signé, mal vérifié ou non révocable ;
- session qui survit à la déconnexion.

Les parades sont le MFA, les politiques de mot de passe, le rate-limiting adaptatif, les jetons de reset à usage unique, la notification à l'utilisateur et la révocation des sessions.

F03, F04, F08, F09, F12 et F13 couvrent cette famille dans l'audit.

### 9.7 Configuration

Les erreurs de configuration sont fréquentes et souvent faciles à corriger :

- en-têtes de sécurité absents (HSTS, CSP, Referrer-Policy, COOP/CORP) ;
- CORS trop permissif ;
- erreurs détaillées (stacktrace, SQL, chemins) ;
- endpoints de debug, de métriques ou de documentation exposés ;
- listing de répertoires ;
- fichiers de sauvegarde accessibles ;
- TLS mal configuré.

Les parades sont les modèles de configuration durcis, les revues régulières, l'inventaire des routes et la suppression de tout ce qui n'est pas nécessaire.

F14, F15, F16 et F17 illustrent cette famille.

### 9.8 Logique métier

La logique métier est difficile à tester automatiquement : elle dépend des règles de l'application. Les défauts typiques sont :

- quantités négatives ou nulles ;
- coupons réutilisables ou prévisibles ;
- contournement d'étapes (commande sans paiement) ;
- conditions de course (double dépense, double coupon) ;
- prix ou totaux recalculés côté client.

Les parades sont la validation serveur, les machines à états explicites, les transactions atomiques et les tests de régression métier.

F18 (quantité négative, panier vide) et F19 (coupon dérivé donnant une remise de 10 %) illustrent cette famille.

### 9.9 Tableau de correspondance

| Famille | Constats | Statut |
|---|---|---|
| Injection SQL | F01, F02 | Confirmé, partiel |
| XSS | F20 | Contrôle négatif |
| XXE | F10 | Confirmé |
| SSRF | F11 | Partiel |
| Contrôle d'accès | F05, F06, F07 | Confirmés |
| Authentification / session | F03, F04, F08, F09, F12, F13 | Confirmés |
| Configuration | F14, F15, F16, F17 | Confirmés |
| Logique métier | F18, F19 | Confirmés |

---

## Chapitre 10 — Analyse et gestion du risque

### 10.1 Du constat au risque

Un constat technique n'est pas un risque. Le risque naît de la rencontre entre une menace, une vulnérabilité et un impact sur un actif. La formule classique est :

```text
Risque = Probabilité × Impact
```

La probabilité dépend de l'exposition, de la facilité d'exploitation et des contrôles existants. L'impact dépend de la sensibilité des données, de la criticité du service et des obligations réglementaires.

### 10.2 Analyse qualitative et quantitative

L'analyse **qualitative** utilise des échelles (faible, moyen, élevé) et des matrices. Elle est rapide, compréhensible par la direction, mais subjective.

L'analyse **quantitative** estime des coûts (perte financière, nombre de clients affectés, jours d'indisponibilité). Elle est plus rigoureuse mais demande des données et du temps.

Dans un audit applicatif, on combine souvent les deux : CVSS pour la sévérité technique, analyse d'impact métier pour la priorisation.

### 10.3 CVSS v3.1

CVSS fournit un score de 0 à 10 et un vecteur. Les métriques de base sont :

| Métrique | Valeurs | Lecture |
|---|---|---|
| **AV** Attack Vector | N, A, L, P | Distance de l'attaquant |
| **AC** Attack Complexity | L, H | Conditions d'exploitation |
| **PR** Privileges Required | N, L, H | Droits nécessaires |
| **UI** User Interaction | N, R | Interaction d'une victime |
| **S** Scope | U, C | Impact limité ou étendu |
| **C/I/A** | N, L, H | Confidentialité, intégrité, disponibilité |

Le score de base est complété par des métriques temporelles (exploitabilité, niveau de correction) et environnementales (contexte de l'organisation). Un score de 9.8 sur un lab n'a pas le même poids que sur un service de paiement exposé à Internet.

Les limites de CVSS sont connues :

- il ne mesure pas l'impact métier ;
- il ne tient pas compte de la qualité des contrôles compensatoires ;
- il peut être contesté sur l'estimation de l'exploitabilité ;
- il ne remplace pas une analyse de risque.

### 10.4 EBIOS RM et ISO 27005

**EBIOS Risk Manager** (ANSSI) structure l'analyse en cinq ateliers : cadrage, sources de risque, scénarios stratégiques, scénarios opérationnels, traitement du risque. Il est adapté aux organisations qui veulent relier les risques techniques aux enjeux métier.

**ISO/IEC 27005** fournit un cadre générique de gestion des risques : identification, analyse, évaluation, traitement, acceptation, surveillance. Il s'articule avec l'ISO 27001 et son SMSI.

Un audit applicatif alimente ces démarches : il fournit des scénarios concrets, des preuves et des recommandations. Il ne les remplace pas.

### 10.5 Impact métier

Pour prioriser, l'auditeur doit traduire chaque constat en impact métier :

- **confidentialité** : fuite de données clients, propriété intellectuelle, secrets ;
- **intégrité** : modification de commandes, de prix, de comptes ;
- **disponibilité** : interruption de service, déni de service ;
- **conformité** : RGPD, PCI DSS, NIS2, DORA ;
- **réputation** : perte de confiance, couverture médiatique ;
- **financier** : fraude, amendes, coût de remédiation.

Une injection SQL sur un annuaire de comptes n'a pas le même impact qu'une injection sur un catalogue public. C'est pourquoi F05 (annuaire) a été coté 6.5 et non 4.3.

### 10.6 Priorisation

La priorisation combine plusieurs dimensions :

| Dimension | Question |
|---|---|
| Sévérité | Quel est le score CVSS ? |
| Exploitabilité | La vulnérabilité est-elle facile à exploiter ? |
| Exposition | L'endpoint est-il accessible ? |
| Impact métier | Quelles données ou fonctions sont touchées ? |
| Contrôles compensatoires | Existe-t-il une protection partielle ? |
| Coût de correction | La correction est-elle simple ou structurelle ? |

Une matrice simple classe les constats en P1 (immédiat), P2 (court terme), P3 (planifié), P4 (amélioration continue). Les critères doivent être explicites et validés avec le commanditaire.

### 10.7 Traitement du risque

Quatre options :

1. **Réduire** : appliquer une mesure de sécurité (patch, contrôle, configuration).
2. **Éviter** : supprimer la fonctionnalité ou l'endpoint dangereux.
3. **Transférer** : externaliser le risque (assurance, tiers).
4. **Accepter** : documenter la décision et surveiller le risque résiduel.

L'acceptation d'un risque doit être formalisée, datée et validée par une autorité compétente. Elle n'est jamais implicite.

### 10.8 Risque résiduel

Après correction, il reste un risque résiduel : les contrôles peuvent être contournés, les dépendances peuvent évoluer, les configurations peuvent dériver. Le re-test et la surveillance continue sont donc indispensables. Un audit sans suivi est un rapport mort.

---

## Chapitre 11 — Cadre légal, éthique et gouvernance

### 8.1 Autorisation

Aucun test sans autorisation écrite, datée et signée. L'autorisation doit préciser :

- le propriétaire de la cible ;
- le périmètre (hôtes, IP, chemins, comptes) ;
- la fenêtre temporelle ;
- les techniques autorisées et interdites ;
- les contacts d'urgence ;
- le traitement des données ;
- la confidentialité.

Le modèle `templates/autorisation_test.md` couvre ces points.

### 8.2 Cadre juridique

- **Maroc** : article 607-3 du Code pénal (accès frauduleux), loi n° 05-20 relative à la cybersécurité, loi n° 09-08 sur les données personnelles (CNDP).
- **France** : articles 323-1 et suivants du Code pénal.
- **Union européenne** : RGPD, NIS2, DORA, directive ePrivacy.
- **International** : Computer Fraud and Abuse Act (États-Unis), Convention de Budapest.

L'auditeur doit connaître le cadre applicable et refuser tout test hors périmètre.

### 8.3 Éthique

- **Ne pas nuire** : pas de déni de service, pas de destruction, pas d'exfiltration massive.
- **Minimiser** : ne collecter que le nécessaire.
- **Protéger** : chiffrer les preuves, limiter l'accès.
- **Restituer** : rendre les conclusions de manière claire et actionable.
- **Signaler** : alerter immédiatement en cas de découverte critique.

### 8.4 Gestion des preuves

Les preuves doivent être :

- **authentiques** : requêtes et réponses réelles ;
- **horodatées** : date, heure, fuseau ;
- **reproductibles** : étapes, payloads, comptes ;
- **intègres** : hash, versionnement, accès contrôlé ;
- **anonymisées** : pas de données personnelles réelles dans les captures.

### 8.5 Gouvernance

L'audit s'inscrit dans un cycle :

```text
Politique de sécurité → Analyse de risques → Audit → Constats
        ↑                                      ↓
   Surveillance ← Re-test ← Plan de remédiation ← Priorisation
```

Les indicateurs (taux de correction, délai moyen, taux de régression) alimentent le comité des risques et la direction.

---

## Chapitre 12 — Méthodologie retenue

### 9.1 Les huit phases

1. **Cadrage** : objectifs, périmètre, autorisation, critères.
2. **Reconnaissance** : technologies, routes, comptes, endpoints.
3. **Cartographie** : site map, flux, rôles.
4. **Tests** : authentification, session, autorisation, injection, configuration, logique.
5. **Validation** : reproduction, faux positifs, statut.
6. **Cotation** : CVSS, impact, priorité.
7. **Rédaction** : rapport, grille, plan.
8. **Restitution** : soutenance, re-test, clôture.

### 9.2 Critères de validation

- **Confirmé** : preuve serveur non ambiguë, impact démontré.
- **Partiel** : vecteur démontré, impact non finalisé.
- **Non confirmé** : test invalide ou hypothèse non reproduite.
- **Contrôle négatif** : absence de vulnérabilité sur le vecteur testé.

Ces critères évitent deux écueils : le **faux positif** (crier au loup) et le **faux négatif** (passer à côté).

### 9.3 Gestion des faux positifs

- reproduire le constat au moins deux fois ;
- vérifier la version et la configuration ;
- comparer avec un témoin ;
- éviter les conclusions hâtives sur un `500` isolé ;
- documenter les tests non concluants.

### 9.4 Priorisation

| Priorité | Critère | Délai |
|---|---|---|
| **P1** | Critique exploitable, impact majeur | 7 jours |
| **P2** | Élevé ou moyen à impact direct | 30 jours |
| **P3** | Moyen de configuration/durcissement | 90 jours |
| **P4** | Faible, amélioration continue | Cycle suivant |

### 9.5 Outils et reproductibilité

- scripts Python versionnés ;
- preuves HTTP brutes ;
- `docker-compose.yml` pour le lab ;
- README de reproduction ;
- calcul CVSS vérifié ;
- journal de test.

### 9.6 Application au projet

Le projet a appliqué cette méthodologie à Juice Shop :

- 19 constats documentés ;
- 16 confirmés, 3 partiels, 0 hypothèse ;
- 2 critiques, 1 élevé, 13 moyens ;
- 1 contrôle négatif ;
- un plan de remédiation P1/P2/P3 ;
- une grille de conformité OWASP/ASVS/ISO/RGPD/PCI DSS.

---

## Chapitre 13 — Rapport, restitution et remédiation

### 13.1 Structure d'un rapport d'audit

Un rapport professionnel suit une structure stable :

1. **Page de garde** : cible, version, dates, auditeur, classification.
2. **Résumé exécutif** : message clair pour la direction, chiffres clés, risques majeurs, recommandations.
3. **Périmètre et méthodologie** : ce qui a été testé, comment, avec quelles limites.
4. **Synthèse des constats** : tableau priorisé, répartition par sévérité.
5. **Constats détaillés** : description, preuve, impact, remédiation, références.
6. **Plan de remédiation** : priorité, responsable, échéance, critère de vérification.
7. **Conformité** : mapping aux référentiels.
8. **Limites et angles morts**.
9. **Annexes** : preuves, journaux, glossaire, références.

Le rapport doit être **lisible à plusieurs niveaux** : la direction lit le résumé exécutif, les développeurs lisent les fiches, l'auditeur lit les preuves. Chaque niveau doit trouver ce qu'il cherche sans parcourir tout le document.

### 13.2 Rédiger le résumé exécutif

Le résumé exécutif répond à quatre questions :

- **Qu'avons-nous fait ?** Périmètre, méthode, période.
- **Qu'avons-nous trouvé ?** Chiffres, risques majeurs.
- **Quel est le risque ?** Impact métier, conformité, réputation.
- **Que faut-il faire ?** Recommandations prioritaires, délais.

Il évite le jargon et les détails techniques. Une phrase comme « un attaquant non authentifié peut obtenir un jeton administrateur » est plus utile que « CWE-89 sur /rest/user/login ».

### 13.3 Qualité des preuves

Une preuve doit être :

- **authentique** : issue de la cible réelle, pas d'une reconstruction ;
- **horodatée** : date, heure, fuseau ;
- **reproductible** : requête complète, compte, payload ;
- **contextualisée** : version de l'application, configuration ;
- **minimisée** : pas de données personnelles inutiles ;
- **protégée** : accès restreint, chiffrement si nécessaire.

Les captures d'écran sont utiles, mais elles ne remplacent pas les requêtes brutes. L'idéal est de combiner les deux : la capture montre l'outil, le fichier HTTP montre la preuve exacte.

### 13.4 Style et honnêteté

Un rapport d'audit n'est pas un document marketing. Il doit :

- distinguer les faits des hypothèses ;
- reconnaître les tests non concluants ;
- ne pas exagérer la sévérité pour impressionner ;
- ne pas minimiser pour protéger ;
- citer les limites du périmètre ;
- éviter les affirmations non étayées.

La crédibilité d'un auditeur repose sur sa capacité à dire « je ne sais pas » ou « ce test n'a pas abouti ». Un faux positif coûte plus cher qu'un constat partiel assumé.

### 13.5 Plan de remédiation

Un bon plan de remédiation est **SMART** :

- **Spécifique** : action précise, pas « améliorer la sécurité » ;
- **Mesurable** : critère de vérification observable ;
- **Atteignable** : réaliste au regard des ressources ;
- **Responsable** : un owner nommé ;
- **Temporel** : une échéance.

Pour chaque constat :

| Élément | Exemple |
|---|---|
| Action | Paramétrer les requêtes SQL du login |
| Responsable | Équipe API |
| Échéance | 7 jours |
| Vérification | `' OR 1=1--` → `401`, aucun jeton admin |
| Dépendances | ORM, tests de non-régression |

Les actions structurelles (middleware d'autorisation, gestion centralisée des erreurs, tests A/B dans la CI) doivent être distinguées des quick wins.

### 13.6 Re-test et clôture

Le re-test vérifie que la correction est effective et qu'elle n'a pas introduit de régression. Il suit le même protocole que le test initial :

1. rejouer la requête d'attaque ;
2. vérifier le statut et le corps ;
3. tester les variantes (encodage, contournement) ;
4. vérifier les fonctionnalités légitimes ;
5. documenter le résultat.

La clôture formelle du constat nécessite une preuve de correction et l'accord du commanditaire. Un constat ne se ferme pas parce que le développeur dit « c'est corrigé ».

### 13.7 Indicateurs

Les indicateurs utiles sont :

- taux de correction des P1/P2/P3 ;
- délai moyen de correction ;
- taux de régression après re-test ;
- couverture des tests d'autorisation ;
- nombre de constats récurrents ;
- délai entre la découverte et la correction.

Ces indicateurs alimentent le comité des risques et permettent de mesurer la maturité.

### 13.8 Restitution orale

La soutenance n'est pas une lecture du rapport. Elle raconte une histoire :

1. **Contexte** : pourquoi cet audit, pour qui ?
2. **Méthode** : comment avez-vous procédé ?
3. **Démonstration** : un cas concret, court et maîtrisé.
4. **Constats** : les trois ou quatre risques majeurs.
5. **Remédiation** : ce qu'il faut faire, dans quel ordre.
6. **Limites** : ce qui n'a pas été testé.
7. **Conclusion** : le message à retenir.

Une démonstration live doit être préparée avec un repli (captures, fichiers de preuve) au cas où l'environnement ne démarre pas. Mieux vaut une démo simple qui fonctionne qu'une démo ambitieuse qui échoue.

---

## Chapitre 14 — Conclusion et perspectives

### 10.1 Bilan

L'audit de Juice Shop montre que les vulnérabilités les plus dangereuses ne sont pas toujours les plus complexes :

- une injection SQL dans le login (F01) suffit à prendre le contrôle de l'application ;
- une question de sécurité devinable (F12) suffit à prendre le contrôle d'un compte ;
- un JWT `alg=none` (F03) suffit à usurper un administrateur ;
- un contrôle d'accès manquant (F05/F06) suffit à lire les données d'autres clients.

Les outils (Burp, Caido) accélèrent la découverte, mais le **raisonnement** reste central : comprendre le flux, comparer les réponses, enchaîner les constats.

### 10.2 Limites

- Juice Shop est la campagne principale; crAPI a une campagne complémentaire ciblée (CAPI-01, test JWT et changement de numéro), pas une couverture exhaustive ;
- F02 et F11 restent partiels; F10 n'a pas été reproduit dans le runtime actuel; F19 est confirmé par l'acceptation d'une remise de 10 % ;
- les captures GUI publiées sont une sélection expurgée ;
- aucun re-test après remédiation ;
- tests client-side et SCA/SAST non exhaustifs.

### 10.3 Perspectives

1. **Finaliser** F02/F11 avec le lab et les outils GUI, puis réévaluer F10 selon le runtime.
2. **Vérifier** les identités A/B de CAPI-01 et compléter la couverture crAPI (mass assignment, rate limiting).
3. **Automatiser** les tests d'autorisation A/B dans la CI.
4. **Intégrer** SAST/SCA/SBOM et la gestion des secrets.
5. **Mesurer** la maturité et les indicateurs de remédiation.
6. **Former** les développeurs à l'OWASP Top 10 et à l'ASVS.
7. **Explorer** l'IA assistée (Burp AI, Caido Assistant) avec esprit critique : l'IA aide à prioriser, mais ne remplace pas la validation.

### 10.4 Message final

Un audit de sécurité n'est pas un rapport de peurs. C'est un **outil de décision** : il éclaire les priorités, responsabilise les équipes et réduit le risque. La valeur d'un audit se mesure à la **correction effective** des vulnérabilités, pas au nombre de pages du rapport.

---

## Annexes

### Annexe A — Checklist WSTG simplifiée

| Catégorie | Tests | Constats du projet |
|---|---|---|
| INFO | Fingerprinting, robots.txt, sitemap | Reconnaissance |
| CONF | En-têtes, fichiers exposés, méthodes HTTP | F15, F17, F20 |
| ATHN | Politique de mot de passe, rate-limit, reset | F08, F09, F12, F13 |
| ATHZ | IDOR, BOLA, BFLA, élévation | F05, F06, F07 |
| SESS | JWT, logout, fixation | F03, F04 |
| INPV | SQLi, XSS, XXE, SSRF | F01, F02, F10, F11, F20 |
| ERRH | Erreurs détaillées | F16 |
| BUSL | Quantités, coupons, flux | F18, F19 |
| CLNT | CORS, DOM XSS | F14, F20 |
| APIT | BOLA, BFLA, consommation | F05, F06, F09 |

### Annexe B — Exemples de vecteurs CVSS

| Cas | Vecteur | Score |
|---|---|---:|
| SQLi non authentifiée, impact total | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 |
| JWT forgé, accès admin | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` | 8.2 |
| BOLA lecture panier | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | 4.3 |
| BOLA/BFLA annuaire | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 |
| XXE lecture fichier | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 |
| Erreurs détaillées | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 |

### Annexe C — Glossaire

| Terme | Définition |
|---|---|
| **ASVS** | Application Security Verification Standard |
| **BOLA** | Broken Object Level Authorization |
| **BFLA** | Broken Function Level Authorization |
| **CVSS** | Common Vulnerability Scoring System |
| **DAST** | Dynamic Application Security Testing |
| **IAST** | Interactive Application Security Testing |
| **JWT** | JSON Web Token |
| **OAST** | Out-of-band Application Security Testing |
| **SAST** | Static Application Security Testing |
| **SCA** | Software Composition Analysis |
| **SSRF** | Server-Side Request Forgery |
| **WSTG** | Web Security Testing Guide |
| **XXE** | XML External Entity |

### Annexe D — Références

- OWASP Top 10:2025 — https://owasp.org/Top10/
- OWASP API Security Top 10:2023 — https://owasp.org/API-Security/
- OWASP ASVS 5.0 — https://owasp.org/www-project-application-security-verification-standard/
- OWASP WSTG 4.2 — https://owasp.org/www-project-web-security-testing-guide/
- OWASP Juice Shop — https://owasp.org/www-project-juice-shop/
- CVSS v3.1 — https://www.first.org/cvss/v3-1/
- CVSS v4.0 — https://www.first.org/cvss/v4-0/
- PTES — http://www.pentest-standard.org/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- ISO/IEC 27001:2022 — https://www.iso.org/standard/27001
- RGPD — https://eur-lex.europa.eu/eli/reg/2016/679/oj
- PCI DSS v4.0.1 — https://www.pcisecuritystandards.org/
- PortSwigger Burp Suite — https://portswigger.net/burp
- Caido — https://caido.io/

---

*Dossier théorique rédigé dans le cadre du module « Cybersécurité et audit de sécurité ». Les références sont fournies à titre pédagogique ; les versions et fonctionnalités des outils doivent être vérifiées sur les sites officiels.*
