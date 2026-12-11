# MODÈLE — Rapport d'audit d'application (Caido / Burp Suite)

Titre : Audit de sécurité de l'application OWASP Juice Shop v20.5.0 (laboratoire local)

## 1. Contexte et cadre
- Sujet : I.1 Audit des applications à l'aide de Caido et Burp Suite — module « Cybersécurité et audit de sécurité ».
- Cible : `http://127.0.0.1:3000` (OWASP Juice Shop v20.5.0, lab local, Node 22).
- Référentiels : OWASP Top 10 2025, OWASP ASVS 5.0, OWASP WSTG 4.2.
- Périodes d'audit et outils utilisés (Burp Suite Community, Caido Basic/Student, scripts Python d'audit).
- Autorisation écrite (annexe : `autorisation_test.md` signé).

## 2. Méthodologie
- Reconnaissance (cartographie des endpoints `/rest/` et `/api/`).
- Tests d'authentification et de gestion de session (JWT).
- Tests de contrôles d'accès (BOLA/BFLA).
- Tests d'injection (SQLi, XXE, SSRF).
- Tests de configuration (CORS, en-têtes de sécurité, erreurs détaillées, endpoints publics).
- Tests de logique métier.
- Cotation des constats par CVSS v3.1 (formule FIRST, vérifiée sur vecteurs de référence 9.8 et 7.5).

## 3. Synthèse des constats
Tableau récapitulatif : ID, constat, référence OWASP/ASVS, score CVSS, sévérité, statut (confirmé / partiel / non confirmé).

## 4. Constats détaillés
Une fiche par constat (voir `audit/findings/F*.md`) : description, CWE, référentiel, CVSS, étapes de reproduction, impact, remédiation, preuves (fichiers d'évidence + captures Burp/Caido à insérer).

## 5. Axes d'amélioration et plan de remédiation
- Requêtes paramétrées partout (suppression des injections SQL/XXE).
- Signature JWT obligatoire (rejet de `alg=none`), révocation des jetons à la déconnexion.
- Contrôle d'accès objet sur toutes les ressources (paniers, articles, utilisateurs).
- Rate-limiting et verrouillage sur l'authentification et la réinitialisation de mot de passe ; suppression des questions de sécurité.
- Politique de mots de passe, MFA pour les comptes privilégiés.
- CORS avec origines explicitement autorisées.
- En-têtes de sécurité (HSTS, CSP restrictive, Referrer-Policy, COOP, CORP).
- Suppression des endpoints publics sensibles (`/ftp`, `/logs`, `/metrics`) ou restriction aux administrateurs.
- Gestion sécurisée des erreurs (pas de stacktrace au client).

## 6. Conclusion et annexe
- Limites de l'audit (lab local, périmètre restreint, tests manuels complétés par scripts automatisés).
- Captures d'écran (annexe : dossier `captures/`).
- Glossaire et références.

---
Ce modèle est à enrichir avec les captures produites lors du walkthrough utilisateur (`projet_audit/walkthrough/burp_caido_walkthrough.md`).
