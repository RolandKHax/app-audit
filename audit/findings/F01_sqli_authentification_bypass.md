# F01 — Contournement d'authentification par injection SQL sur /rest/user/login

**Risque** : Authentification contournée, obtention d'un jeton administrateur  
**CWE** : CWE-89 (Neutralisation incorrecte des éléments spéciaux utilisés dans une commande SQL)  
**Référentiels** : OWASP Top 10 2025 — A05 Injection ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V1.2 Injection Prevention, V6.3 General Authentication Security ; WSTG 4.2 — WSTG-INPV-05
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H — **9.8 (Critique)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T06_contournement_authentification.txt` (payload `' OR 1=1--` → `200`, compte `admin@juice-sh.op`), `audit/evidence/T06_temoin_authentification.txt` (témoin → `401`), `audit/evidence/R2_10_jeton_apres_logout.txt` (structure du jeton de connexion, dont le hash du mot de passe)

## Constat
L'endpoint `POST /rest/user/login` construit une requête SQL en concaténant directement l'adresse e-mail fournie. En soumettant l'e-mail `' OR 1=1--` avec n'importe quel mot de passe, l'application authenticera l'attaquant sous le premier compte de la table Users, soit le compte administrateur `admin@juice-sh.op`.

Lors de l'audit :
- la requête témoin (mauvais mot de passe) retourne `401 Invalid email or password.` (comportement attendu) ;
- la requête `' OR 1=1--` retourne `200` avec un jeton JWT dont le payload contient `email: admin@juice-sh.op` et `role: admin`. Comme pour tout jeton de connexion Juice Shop, le payload embarque aussi les données du compte, dont le hachage du mot de passe (observé sur le jeton du compte A, preuve `R2_10_jeton_apres_logout.txt`).

Le payload injecté est stocké dans le cookie/jeton de session, donc réutilisable sur tous les endpoints protégés (`/api/Users`, `/rest/basket/:id`, etc.).

## Étapes de reproduction
1. `POST /rest/user/login` avec `{"email":"' OR 1=1--","password":"n'importe quoi"}`.
2. Observer le code `200` et extraire le champ `authentication.token` de la réponse JSON.
3. Appeler `GET /api/Users` avec ce jeton : la liste des 29 comptes est retournée, dont l'administrateur.

## Impact
Contrôle total du compte administrateur (lecture/modification de tous les comptes, accès aux fonctions administratives, usurpation d'identité). Les jetons de connexion Juice Shop contiennent par ailleurs les données du compte, dont le hachage du mot de passe (observé sur R2_10), ce qui facilite le crackage hors ligne.

## Remédiation
- Utiliser exclusivement des requêtes paramétrées (prepared statements) via l'ORM Sequelize pour toutes les requêtes construites à partir de données utilisateur.
- Ne jamais inclure de secrets (hachage de mot de passe) dans le payload d'un JWT.
- Appliquer une politique de verrouillage de compte et un rate-limiting sur l'authentification.

---
*Fichier : audit/findings/F01_sqli_authentification_bypass.md — prévoir la capture Burp Repeater / Caido Replay correspondante dans le rapport final.*
