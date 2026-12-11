# F13 — Divulgation de la question de sécurité sans authentification

**Risque** : Un attaquant récupère la question de sécurité de n'importe quel compte pour préparer une attaque de réinitialisation de mot de passe  
**CWE** : CWE-200 (Divulgation d'informations à un acteur non autorisé)  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V6.4 Authentication Factor Lifecycle and Recovery ; WSTG 4.2 — WSTG-ATHN-08
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/R3_07_reset_password_jim.txt` (réponse de `GET /rest/user/security-question?email=jim@juice-sh.op`)

## Constat
`GET /rest/user/security-question?email=<compte>` retourne la question de sécurité associée au compte (ex. jim : « Your eldest siblings middle name? »), sans authentification et sans indication de l'existence préalable du compte. Cela alimente directement l'attaque F12.

## Étapes de reproduction
1. `GET /rest/user/security-question?email=jim@juice-sh.op`.
2. Observer le code `200` et le champ `question`.

## Impact
Réduction de l'espace de猜测 (guessing) pour la réinitialisation de mot de passe ; facilite le ciblage des comptes.

## Remédiation
- Ne divulguer la question de sécurité qu'après authentification du propriétaire du compte, ou abandonner ce mécanisme (voir F12).
- Réponse identique (ou absence de réponse) pour les comptes inconnus afin d'éviter l'énumération.

---