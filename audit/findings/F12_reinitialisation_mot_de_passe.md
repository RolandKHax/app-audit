# F12 — Réinitialisation de mot de passe par réponse de sécurité faible (compte jim) et absence de verrouillage

**Risque** : Prise de contrôle d'un compte tiers par devinette de sa réponse de sécurité  
**CWE** : CWE-640 (Vérification faible d'un secret de récupération) ; CWE-307  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V6.4 Authentication Factor Lifecycle and Recovery ; WSTG 4.2 — WSTG-ATHN-09
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N — **9.1 (Critique)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/R2_04_reinitialisation_mdp.txt`, `audit/evidence/R3_07_reset_password_jim.txt` (réponse `200` et objet utilisateur de jim avec le nouveau hachage).

## Constat
L'endpoint `POST /rest/user/reset-password` permet de réinitialiser le mot de passe de n'importe quel compte sur simple présentation de l'e-mail et de la réponse à sa question de sécurité, sans authentification préalable. La question de sécurité est divulguée par `GET /rest/user/security-question?email=<compte>` (ex. pour jim : « Your eldest siblings middle name? »). La réponse de jim (`Samuel`) est devinable : la réinitialisation retourne `200` et le nouveau profil utilisateur, y compris le hachage de son nouveau mot de passe.

Aucun verrouillage n'est observé : 20 tentatives de réinitialisation avec des réponses fausses (en faisant tourner l'en-tête `X-Forwarded-For`) retournent toutes `401`, aucun `429`. La limitation de taux est indexée sur `X-Forwarded-For`, usurpable par l'attaquant.

## Étapes de reproduction
1. `GET /rest/user/security-question?email=jim@juice-sh.op` → question divulguée.
2. `POST /rest/user/reset-password` avec `{"email":"jim@juice-sh.op","answer":"Samuel","new":"NewPass!2026","repeat":"NewPass!2026"}` → `200`, mot de passe de jim réinitialisé, profil complet (incluant le nouveau hachage de mot de passe) retourné.

## Impact
Prise de contrôle de tout compte disposant d'une réponse de sécurité devinable ou obtenue par ingénierie sociale ; pour jim (compte démo), prise de contrôle complète.

## Remédiation
- Remplacer les questions de sécurité par des mécanismes robustes (lien de réinitialisation par e-mail avec jeton à usage limité et expiration courte).
- Rate-limiting strict par IP et par compte cible, messages d'erreur identiques en cas d'échec.
- Ne jamais retourner le hachage de mot de passe (ni aucun secret) dans une réponse API.

---