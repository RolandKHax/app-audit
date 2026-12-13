# Support de soutenance

## Audit de sécurité de OWASP Juice Shop v20.5.0 avec Caido et Burp Suite

**Module « Cybersécurité et audit de sécurité » — Sujet I.1**  
Chafiq Boulghallat et KPADENOU Kossi Roland — ENSA Béni Mellal — 13 décembre 2026

> **Mode d'emploi** : 18 diapositives, 12 minutes de présentation + 3 minutes de démonstration + 5 minutes de questions. Les notes d'orateur sont sous chaque diapositive. Les captures GUI sont à insérer dans les emplacements `[CAPTURE ...]` avant la soutenance.

---

## Diapositive 1 — Titre

**Audit de sécurité de OWASP Juice Shop v20.5.0**  
*Applications web et API avec Caido et Burp Suite*

- Module Cybersécurité et audit de sécurité — Sujet I.1
- Chafiq Boulghallat et KPADENOU Kossi Roland
- ENSA Béni Mellal, 13 décembre 2026

**Notes** : « Bonjour. Je vais présenter l'audit de sécurité que j'ai mené sur OWASP Juice Shop v20.5.0, une application web volontairement vulnérable, avec une démarche structurée autour de Caido et Burp Suite. Je présenterai le périmètre, la méthodologie, les constats principaux, le plan de remédiation et les limites. »

---

## Diapositive 2 — Problématique et objectifs

**Problématique** : comment auditer une application web et son API de manière reproductible, priorisée et défendable ?

**Objectifs** :

1. Cadrer un périmètre et une autorisation.
2. Cartographier l'application et son API.
3. Identifier et valider des vulnérabilités.
4. Coter le risque (CVSS v3.1).
5. Relier les constats aux référentiels.
6. Produire un plan de remédiation vérifiable.

**Notes** : « L'objectif n'est pas de lancer un scanner et de recopier des alertes. Il s'agit de comprendre l'application, de reproduire les faiblesses, de distinguer le confirmé du potentiel et de proposer des corrections priorisées. »

---

## Diapositive 3 — Périmètre et cadre

| Élément | Détail |
|---|---|
| Cible | OWASP Juice Shop v20.5.0 |
| URL | `http://127.0.0.1:3000` |
| Type | Audit web/API, boîte grise, lab local |
| Périmètre | Authentification, session, autorisation, injection, configuration, logique métier |
| Exclusions | Production, DoS, ingénierie sociale, crAPI |
| Cadre | Autorisation écrite, données synthétiques, non-dommage |

**Notes** : « La cible est un laboratoire local, accessible uniquement sur la boucle locale. Même si l'application est volontairement vulnérable, j'ai formalisé une autorisation et un périmètre. Les tests de déni de service et d'ingénierie sociale sont exclus. »

---

## Diapositive 4 — Méthodologie

```text
Cadrage → Reconnaissance → Cartographie → Tests
   → Validation → Cotation CVSS → Rapport → Restitution
```

**Référentiels** :

- OWASP WSTG 4.2 (comment tester)
- OWASP ASVS 5.0 (exigences)
- OWASP Top 10:2025 (risques applicatifs)
- OWASP API Top 10:2023 (risques API)
- CVSS v3.1 (sévérité)
- ISO 27001 / RGPD / PCI DSS (gouvernance)

**Notes** : « La méthodologie combine le WSTG pour les tests, l'ASVS pour les exigences, le Top 10 pour la classification et CVSS pour la priorisation. Chaque constat est qualifié : confirmé, partiel, non confirmé ou contrôle négatif. »

---

## Diapositive 5 — Architecture du lab

```text
Navigateur ──► Burp / Caido ──► Juice Shop (Node 22)
                                     │
                                     ├── API REST /api/
                                     ├── API REST /rest/
                                     └── SQLite
```

- Conteneur `bkimminich/juice-shop:v20.5.0`
- Port `127.0.0.1:3000` uniquement
- Frontend Angular, backend Express
- Comptes de test A/B, compte admin, compte `jim`

**Notes** : « L'application est une SPA Angular avec une API Express et une base SQLite. Le proxy s'intercale entre le navigateur et l'application. Le lab est déployé par Docker Compose, avec un port lié à la boucle locale. »

---

## Diapositive 6 — Outils : Burp Suite et Caido

| Critère | Burp Community | Caido |
|---|---|---|
| Proxy/Repeater | Oui | Oui (Replay) |
| Automatisation | Intruder bridé | Automate + Workflows |
| Scanner | Non | Plugin |
| OAST | Non (Pro) | Non natif |
| Points forts | Écosystème, référence | Légèreté, interface moderne, Student Plan |

**Complémentarité** : Burp pour la richesse et les preuves GUI ; Caido pour la fluidité et les workflows.

**Notes** : « Burp Community est la référence, mais limité : pas de scanner, pas de Collaborator. Caido est plus léger et moderne. Le projet montre leur complémentarité : Burp pour le rejeu et les captures, Caido pour l'exploration et l'automatisation. »

---

## Diapositive 7 — Synthèse chiffrée

| Indicateur | Valeur |
|---|---:|
| Constats documentés | 19 |
| Confirmés | **16** |
| Partiels | **2** (F02, F11) |
| Hypothèse | **1** (F19) |
| Contrôle négatif | 1 (F20) |
| Critiques | **2** |
| Élevés | **1** |
| Moyens | **13** |
| Faibles | 0 |

**Notes** : « 19 constats documentés, 16 confirmés, 3 partiels et aucune hypothèse restante. Les deux critiques sont F01 et F12 ; l'élevé est F03. Je distingue volontairement les constats confirmés des pistes non finalisées. »

---

## Diapositive 8 — Risque n°1 : SQLi d'authentification (F01, 9.8)

```http
POST /rest/user/login
{"email":"' OR 1=1--","password":"x"}
→ 200 OK, JWT admin
```

- Aucune authentification nécessaire
- Prise de contrôle de l'application
- Impact : accès aux données et fonctions admin

**Remédiation** : requêtes paramétrées, validation, tests de non-régression.

`[CAPTURE F01 — Repeater + réponse + JWT décodé]`

**Notes** : « C'est le constat le plus grave. La charge `' OR 1=1--` neutralise la clause de mot de passe et retourne le compte admin. Un attaquant non authentifié obtient un jeton administrateur. La correction est classique : requêtes paramétrées. »

---

## Diapositive 9 — Risque n°2 : reset de mot de passe (F12, 9.1)

1. `GET /rest/user/security-question?email=jim@juice-sh.op` → question divulguée.
2. Réponse `Samuel` devinée.
3. `POST /rest/user/reset-password` → `200`, mot de passe changé.

- Aucune authentification, aucun verrouillage efficace.
- 20 tentatives sans `429`.

**Remédiation** : reset par jeton à usage unique, rate-limiting, notification, suppression des questions.

`[CAPTURE F12 — question + reset + réponse]`

**Notes** : « Le deuxième critique est une chaîne : on découvre la question de sécurité, on devine la réponse, on change le mot de passe. Les questions de sécurité sont un mécanisme faible ; il faut les remplacer par un jeton à usage unique. »

---

## Diapositive 10 — JWT `alg=none` (F03, 8.2)

- Jeton forgé : `{"alg":"none","typ":"JWT"}`
- Payload : `{"data":{"id":1,"role":"admin"}}`
- `GET /api/Users` → `200`, liste des 29 comptes.

**Remédiation** : liste blanche d'algorithmes, vérification obligatoire de la signature, rejet de `none`.

`[CAPTURE F03 — Decoder + requête + réponse]`

**Notes** : « L'application accepte un JWT non signé. C'est une erreur de configuration classique : le serveur doit imposer une liste blanche d'algorithmes et vérifier la signature. »

---

## Diapositive 11 — BOLA/BFLA (F05, 6.5 ; F06, 4.3)

Avec un compte client A :

- `GET /rest/basket/8` → panier de B
- `GET /api/BasketItems/10` → item de B
- `PUT /api/BasketItems/10` → modification du panier de B
- `GET /api/Users/` → 29 comptes (e-mails, rôles, IP)

**Cause** : autorisation au niveau de l'authentification, pas de l'objet ni de la fonction.

**Remédiation** : contrôle de propriété, `/api/Users` admin only, tests A/B.

`[CAPTURE F05/F06 — deux sessions A/B + jeton décodé]`

**Notes** : « Un client authentifié peut lire et modifier les paniers d'autres clients, et lister l'annuaire complet. C'est un défaut d'autorisation objet et fonction. La correction consiste à vérifier l'appartenance et le rôle à chaque requête. »

---

## Diapositive 12 — XXE (F10, 6.5)

```xml
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<root>&xxe;</root>
```

- `POST /file-upload` → `410 Gone`
- La réponse actuelle ne reflète ni le XML ni le contenu d’un fichier. Une ancienne preuve positive provient d’un runtime différent ; le résultat reste à réconcilier.

**Remédiation** : désactiver DTD/entités externes, supprimer l'endpoint déprécié.

`[CAPTURE F10 — requête multipart + réponse 410]`

**Notes** : « Le rejeu actuel retourne 410 sans contenu de fichier. Une ancienne preuve diffère ; je ne présente donc pas cette faille comme reproduite dans le runtime courant. »

---

## Diapositive 13 — Configuration et logique métier

| Constat | CVSS | Résumé |
|---|---:|---|
| F14 CORS `*` | 5.3 | Origine wildcard |
| F15 En-têtes manquants | 5.3 | HSTS, CSP, Referrer-Policy, COOP/CORP |
| F16 Erreurs détaillées | 5.3 | Stacktraces, SQLITE_ERROR |
| F17 Endpoints publics | 5.3 | `/ftp`, `/logs`, `/metrics`, `/api-docs` |
| F18 Logique panier | 4.3 | Quantité négative, panier vide |

**Notes** : « Ces constats sont moins spectaculaires mais révèlent une maturité insuffisante. Ils sont souvent faciles à corriger : en-têtes, restriction d'endpoints, validation métier. »

---

## Diapositive 14 — Constats partiels : l'honnêteté de l'audit

| Constat | Statut | Ce qui manque |
|---|---|---|
| F02 SQLi recherche | Partiel | Extraction UNION non démontrée |
| F10 XXE | Partiel | Le rejeu actuel retourne `410` sans contenu de fichier |
| F11 SSRF | Partiel | Aucun callback listener |

**Message** : un audit crédible distingue le prouvé du potentiel.

**Notes** : « Je tiens à être transparent : F02 ne démontre pas d'extraction, F10 reste à réconcilier car le rejeu actuel retourne `410` sans contenu de fichier et F11 n'a pas reçu de callback. Je les classe partiels et les exclus du décompte confirmé. F19, lui, est confirmé par l'application d'une remise de 10 %. »

---

## Diapositive 15 — Plan de remédiation

| Priorité | Constats | Délai | Exemples d'actions |
|---|---|---|---|
| **P1** | F01, F12, F13, F03 | 7 jours | Requêtes paramétrées, reset par jeton, JWT signé |
| **P2** | F05, F06, F07, F19 | 30 jours | Autorisation objet/fonction, contrôle des champs et règles de coupon |
| **P3** | F02, F04, F08–F11, F13–F18 | 90 jours | Réconcilier les partiels ; session, mot de passe, rate-limit, configuration et logique métier |

**Suivi** : taux de correction, délai moyen, taux de régression, couverture des tests A/B.

**Notes** : « Le plan est priorisé par risque et par impact. Les P1 sont à corriger avant toute mise en production. Chaque correction a un critère de vérification et un re-test. »

---

## Diapositive 16 — Conformité et gouvernance

| Référentiel | Couverture |
|---|---|
| OWASP Top 10:2025 | A01, A02, A05, A06, A07, A10 |
| API Top 10:2023 | API1–API6, API8, API9 (API7 partiel) |
| ASVS 5.0 | V1, V2, V3, V5, V6, V7, V8, V9, V13, V15, V16 |
| ISO 27001 | A.8.9, A.8.26, A.8.28, A.8.29… |
| RGPD | Art. 25, Art. 32 |
| PCI DSS | 6.2.4, 8.3 |

**Notes** : « Les constats sont reliés aux référentiels. Ce n'est pas une certification : c'est une lecture de conformité qui aide la gouvernance à prioriser. »

---

## Diapositive 17 — Limites et perspectives

**Limites** :

- F02, F10 et F11 partiels ;
- CAPI-01 est confirmé selon la comparaison A/B rapportée, sous réserve de vérification d'identité avant diffusion ;
- changement de numéro crAPI partiel; mass assignment, rate limiting et SSRF non testés ;
- pas de re-test après remédiation ;
- tests client-side et SCA/SAST non exhaustifs.

**Perspectives** :

- finaliser F02/F11 et vérifier les identités A/B de CAPI-01 ;
- compléter les tests crAPI non réalisés ;
- automatiser les tests A/B dans la CI ;
- intégrer SAST/SCA/SBOM ;
- mesurer la maturité.

**Notes** : « Un audit honnête a des limites. Les perspectives montrent comment passer d'un exercice pédagogique à une démarche industrielle. »

---

## Diapositive 18 — Conclusion et questions

**3 messages à retenir** :

1. Les vulnérabilités les plus graves sont souvent **simples** : SQLi, reset, JWT.
2. La **méthode** (WSTG, ASVS, CVSS) compte autant que l'outil.
3. La **correction vérifiée** est la seule mesure qui compte.

**Merci — Questions ?**

`[CAPTURE Site map / dashboard final]`

**Notes** : « Pour conclure : les risques majeurs sont une injection SQL d'authentification et un reset de mot de passe devinable. La méthode et la preuve font la différence. La valeur de l'audit se mesure à la correction effective. Merci ; je suis disponible pour vos questions. »

---

## Scénario de démonstration live (3 minutes)

### Option A — Démo F01 (recommandée)

1. Ouvrir Burp → Proxy → HTTP history, montrer `POST /rest/user/login`.
2. Envoyer dans Repeater.
3. Témoin : mauvais mot de passe → `401`.
4. Attaque : `{"email":"' OR 1=1--","password":"x"}` → `200`.
5. Decoder le JWT, montrer `role: admin`.
6. Ouvrir `/api/Users` avec le jeton → liste des comptes.

**Phrase de transition** : « Une seule requête suffit à passer de non authentifié à administrateur. »

### Option B — Démo F05 (si F01 est bloquée)

1. Deux navigateurs/profils A et B.
2. Connexion A, puis `GET /rest/basket/<id-B>` → `200`.
3. Montrer le jeton de A (`role: customer`) et le panier de B.

### Option C — Repli sans lab

Si le lab n'est pas disponible :

- montrer les fichiers de preuve `T06_contournement_authentification.txt` et `R2_10_jeton_apres_logout.txt` ;
- expliquer la requête et la réponse ;
- montrer la fiche F01 et le journal de test ;
- assumer : « Les preuves sont brutes et reproductibles ; les captures GUI sont dans le dossier de rendu. »

---

## Plan de présentation (12 minutes)

| Temps | Diapositives | Contenu |
|---|---|---|
| 0:00–1:00 | 1–2 | Titre, problématique, objectifs |
| 1:00–2:30 | 3–5 | Périmètre, méthodologie, architecture |
| 2:30–4:00 | 6–7 | Outils, synthèse chiffrée |
| 4:00–7:00 | 8–11 | F01, F12, F03, F05/F06 |
| 7:00–8:30 | 12–14 | XXE, configuration, constats partiels |
| 8:30–10:00 | 15–16 | Remédiation, conformité |
| 10:00–11:00 | 17 | Limites, perspectives |
| 11:00–12:00 | 18 | Conclusion, questions |
| 12:00–15:00 | Démo | F01 ou F05 |

---

## Questions probables du jury

| Question | Réponse courte |
|---|---|
| Pourquoi 16 confirmés et pas 19 ? | F02, F10 et F11 restent partiels. F19 est confirmé; seuls les constats étayés par une preuve suffisante entrent dans les 16. |
| Pourquoi CVSS 6.5 pour F05 ? | Le vecteur inclut la confidentialité élevée de l'annuaire (`C:H`), pas seulement le panier (`C:L`). |
| Burp ou Caido ? | Les deux sont complémentaires : Burp pour la référence et les captures, Caido pour la légèreté et les workflows. |
| Avez-vous testé crAPI ? | Oui, campagne ciblée : un accès BOLA à la localisation est rapporté, la validation JWT est un contrôle négatif et le changement de téléphone reste partiel. |
| Comment avez-vous évité les faux positifs ? | Reproduction, témoin, comparaison, statut partiel lorsque l'impact n'est pas prouvé. |
| Les captures sont-elles authentiques ? | Oui. Le dépôt contient une sélection expurgée; les originaux avec jetons ou données personnelles restent hors publication. |
| Quel est le risque le plus grave ? | F01 : SQLi d'authentification, 9.8, prise de contrôle admin sans authentification. |
| Que faire en premier ? | P1 : F01, F12, F13, F03 sous 7 jours. |

---

## Check-list avant la soutenance

- [ ] Relire le rapport et les 20 fiches (F01–F20).
- [ ] Vérifier que les chiffres sont cohérents (16/2/1).
- [ ] Vérifier les captures expurgées et les preuves A/B avant la présentation.
- [ ] Tester la démo F01 ou F05 dans le lab.
- [ ] Préparer un repli si le lab ne démarre pas.
- [ ] Vérifier l'autorisation signée.
- [ ] Chronométrer la présentation (12 minutes).
- [ ] Préparer les réponses aux questions probables.
- [ ] Sauvegarder le support en PDF et PPTX.
- [ ] Arriver avec une copie du rapport et du journal de test.
