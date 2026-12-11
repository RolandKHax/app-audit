# F08 — Mot de passe faible accepté à l'inscription (« 1 »)

**Risque** : Comptes protégés par un mot de passe triviale, vulnérables au brute force et au remplissage de identifiants  
**CWE** : CWE-521 (Exigence de mot de passe faible)  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V6.2 Password Security ; WSTG 4.2 — WSTG-ATHN-07
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N — **6.5 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T02_inscription_mot_de_passe_faible.txt` (inscription avec mot de passe `1` acceptée)

## Constat
L'application accepte n'importe quel mot de passe à l'inscription, y compris `1` (un seul caractère), sans longueur minimale, sans complexité et sans vérification contre des listes de mots de passe connus compromis.

## Étapes de reproduction
1. S'enregistrer avec `{"email":"test@example.com","password":"1","passwordRepeat":"1"}`.
2. Observer le code `200` et la création du compte.

## Impact
Comptes facilement compromettables par brute force ou credential stuffing ; ces comptes servent de point d'entrée pour d'autres attaques (BOLA, injection, etc.).

## Remédiation
- Imposer une politique de mots de passe robuste (longueur ≥ 12 caractères, vérification contre les bases de mots de passe compromis, NIST SP 800-63B).
- Proposer l'authentification multifacteur (MFA) pour les comptes privilégiés.

---