# F07 — Assignation en masse : attribution du rôle administrateur à l'inscription

**Risque** : Un nouveau client peut se créer un compte avec le rôle `admin`  
**CWE** : CWE-915 (Modification incorrecte d'un objet dynamiquement déterminé)  
**Référentiels** : OWASP Top 10 2025 — A01 Broken Access Control ; OWASP API Top 10 2023 — API3 Broken Object Property Level Authorization ; ASVS 5.0 — V8.3 Operation Level Authorization, V15.3 Defensive Coding ; WSTG 4.2 — WSTG-BUSL-03
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N — **6.5 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T02_mass_assignment_role_admin.txt` (enregistrement avec `"role":"admin"` accepté)

## Constat
Lors de l'enregistrement (`POST /api/Users` ou inscription via l'interface), le champ `role` est accepté et appliqué sans vérification. Un compte enregistré avec `"role":"admin"` obtient les privilèges d'administrateur (le compte `massassign.2cbb67@example.com` figure en base avec le rôle admin).

## Étapes de reproduction
1. S'enregistrer avec `{"email":"attaquant@example.com","password":"...","passwordRepeat":"...","role":"admin"}`.
2. S'authentifier et appeler `GET /api/Users` ou `/rest/user/authentication-details` : le rôle `admin` est présent dans le profil.

## Impact
Élévation de privilèges à l'inscription ; accès aux fonctionnalités réservées aux administrateurs.

## Remédiation
- Ne jamais lier directement les données d'entrée au modèle de persistance (interdire le mass assignment sur les champs sensibles : `role`, `isActive`, `deluxeToken`, `id`).
- Maintenir une liste blanche des champs modifiables lors de l'inscription et mettre à jour le rôle uniquement par un processus administratif contrôlé.

---