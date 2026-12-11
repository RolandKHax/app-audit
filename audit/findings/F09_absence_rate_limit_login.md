# F09 — Absence de rate-limiting et de verrouillage sur l'authentification

**Risque** : Attaques par force brute et par remplissage de identifiants (credential stuffing) non entravées  
**CWE** : CWE-307 (Restreint insuffisant des tentatives d'authentification excessives)  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication, API4 Unrestricted Resource Consumption ; ASVS 5.0 — V2.4 Anti-automation, V6.3 General Authentication Security ; WSTG 4.2 — WSTG-ATHN-03
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N — **6.5 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T03_limitation_des_tentatives.txt` (15 échecs de connexion en ~0,3 s, tous `401`, aucun `429`)

## Constat
L'endpoint de connexion n'applique aucune limitation de fréquence : 15 tentatives d'authentification échouées en environ 0,3 seconde retournent toutes `401` sans aucun code `429 Too Many Requests`, sans CAPTCHA et sans verrouillage de compte. L'endpoint de réinitialisation de mot de passe `/rest/user/reset-password` est limité par l'en-tête `X-Forwarded-For`, qu'un attaquant peut usurper pour contourner la limitation (20 essais avec des valeurs `X-Forwarded-For` tournantes : aucun `429` observé).

## Étapes de reproduction
1. Effectuer plusieurs connexions échouées en succession rapide avec des mots de passe erronés.
2. Vérifier qu'aucun `429` ni verrouillage n'intervient.
3. Pour la réinitialisation de mot de passe, répéter les tentatives avec des valeurs `X-Forwarded-For` différentes à chaque requête.

## Impact
Force brute sur les comptes, credential stuffing, énumération indirecte via les messages d'erreur différenciés.

## Remédiation
- Rate-limiting côté serveur par adresse IP et par compte (ex. 5 échecs → verrouillage temporaire + CAPTCHA).
- Ne pas se fier à `X-Forwarded-For` pour le rate-limiting sans validation de l'infrastructure de proxy de confiance.
- Messages d'erreur d'authentification génériques et indistinguibles.

---