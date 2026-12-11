# F03 — Acceptation des JWT sans signature (algorithme none)

**Risque** : Usurpation de n'importe quel compte, y compris administrateur, par jeton forgé non signé  
**CWE** : CWE-347 (Vérification incorrecte de la signature cryptographique)  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V9.1 Token Source and Integrity ; WSTG 4.2 — WSTG-SESS-01, WSTG-ATHN-04
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N — **8.2 (Élevé)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/R3_05_jwt_alg_none.txt`, `audit/evidence/R2_07_jwt_alg_none.txt` (jeton `eyJhbGciOiAibm9uZSIsICJ0eXAiOiAiSldUIn0...` en `Authorization` et `Set-Cookie`)

## Constat
L'application accepte les jetons JWT dont l'en-tête déclare `"alg":"none"` (aucune signature). Un attaquant peut donc forger un jeton à sa convenance (par exemple `{data:{id:1,email:"admin@juice-sh.op",role:"admin"}}`) ; le serveur le considère comme valide et y attache la confiance correspondante.

Lors de l'audit, un jeton `alg=none` faisant passer l'appelant pour `admin@juice-sh.op` a permis d'appeler `GET /api/Users` avec succès : la réponse retourne les 29 comptes de l'application, dont l'administrateur.

## Étapes de reproduction
1. Forger un JWT avec `"alg":"none"` et un payload `{"data":{"id":1,"email":"admin@juice-sh.op","role":"admin"},"iat":...,"exp":...}`.
2. Appeler `GET /api/Users` avec l'en-tête `Authorization: Bearer <jeton forgé>`.
3. Observer le code `200` et la liste des comptes dont l'administrateur.

## Impact
Usurpation d'identité totale de tout compte de l'application, élévation de privilèges jusqu'au rôle administrateur, contournement de toute logique d'autorisation fondée sur le jeton.

## Remédiation
- Rejeter explicitement `alg=none` ; n'accepter que l'algorithme attendu (RS256 ici, clé publique `encryptionkeys/jwt.pub`).
- Vérifier la signature du jeton à chaque utilisation (middlewares d'authentification).
- Réduire la durée de vie des jetons et mettre en place une liste de révocation (blacklist) à la déconnexion (voir F04).

---
*Preuves à joindre : construction du jeton dans le décodeur (Burp Decoder / Caido Decoder) et réponse de /api/Users.*
