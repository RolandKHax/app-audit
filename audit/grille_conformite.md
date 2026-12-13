# Grille de conformité — OWASP Juice Shop v20.5.0

**Référentiels** : OWASP Top 10:2025, OWASP API Security Top 10:2023, OWASP ASVS 5.0.0, OWASP WSTG 4.2, ISO/IEC 27001:2022 (Annexe A), RGPD, PCI DSS v4.0.1.  
**Version** : 1.2 — 13 décembre 2026. Les mappings sont indicatifs et doivent être validés par l'équipe conformité de l'organisation.

> **Décompte** : 19 vulnérabilités documentées — **16 confirmées**, **3 partielles** (F02, F10, F11), **0 hypothèse non confirmée**. F19 est confirmé par l'acceptation d'un coupon dérivé avec 10 % de remise. Le contrôle négatif F20 ne compte pas comme vulnérabilité. Les scores des constats partiels décrivent le scénario potentiel et ne sont pas agrégés au risque confirmé.

## 1. Constats

| ID | Constat | Sévérité | CVSS | OWASP 2025 | API 2023 | ASVS 5.0 | WSTG 4.2 | ISO 27001 | RGPD | PCI DSS | Statut |
|---|---|---|---|---|---|---|---|---|---|---|---|
| F01 | SQLi sur /rest/user/login (`' OR 1=1--` → admin) | Critique | 9.8 | A05 Injection | API2 Broken Authentication | V1.2 Injection Prevention ; V6.3 General Authentication Security | WSTG-INPV-05 | A.8.28, A.8.29 | Art. 32 | 6.2.4, 6.3 | Confirmé |
| F02 | SQLi potentielle sur `/rest/products/search` (extraction non démontrée) | Élevé (potentiel) | 7.5 | A05 Injection | — | V1.2 Injection Prevention | WSTG-INPV-05 | A.8.28, A.8.29 | Art. 32 | 6.2.4 | Partiel |
| F03 | JWT forgé avec algorithme `none` accepté | Élevé | 8.2 | A07 Authentication Failures | API2 Broken Authentication | V9.1 Token Source and Integrity | WSTG-SESS-01, WSTG-ATHN-04 | A.8.28, A.8.29 | Art. 32 | 6.2.4, 8.3 | Confirmé |
| F04 | Réutilisation du jeton après logout | Moyen | 5.4 | A07 Authentication Failures | API2 Broken Authentication | V7.4 Session Termination | WSTG-SESS-06 | A.8.28 | Art. 32 | 8.3 | Confirmé |
| F05 | BOLA panier + BFLA annuaire (`/api/Users`) | Moyen | 6.5 | A01 Broken Access Control | API1 BOLA ; API5 BFLA | V8.2 General Authorization Design ; V8.3 Operation Level Authorization | WSTG-ATHZ-02, WSTG-ATHZ-04 | A.8.26, A.8.28 | Art. 32 | 6.2.4 | Confirmé |
| F06 | Modification d'un item de panier tiers via `/api/BasketItems/:id` | Moyen | 4.3 | A01 Broken Access Control | API1 Broken Object Level Authorization (BOLA) | V8.2 General Authorization Design ; V8.3 Operation Level Authorization | WSTG-ATHZ-04 | A.8.26, A.8.28 | Art. 32 | 6.2.4 | Confirmé |
| F07 | Champ `role` contrôlable à l'inscription | Moyen | 6.5 | A01 Broken Access Control | API3 Broken Object Property Level Authorization | V8.3 Operation Level Authorization ; V15.3 Defensive Coding | WSTG-BUSL-03 | A.8.26, A.8.28 | Art. 32 | 6.2.4 | Confirmé |
| F08 | Politique de mot de passe absente (`1` accepté) | Moyen | 6.5 | A07 Authentication Failures | API2 Broken Authentication | V6.2 Password Security | WSTG-ATHN-07 | A.8.28 | Art. 32 | 8.3 | Confirmé |
| F09 | 15 échecs en ~0,3 s, aucun 429 | Moyen | 6.5 | A07 Authentication Failures | API2 Broken Authentication ; API4 Unrestricted Resource Consumption | V2.4 Anti-automation ; V6.3 General Authentication Security | WSTG-ATHN-03 | A.8.28 | Art. 32 | 8.3.4 | Confirmé |
| F10 | XXE potentielle : ancienne preuve positive, rejeu actuel sans contenu du fichier | Moyen potentiel | 6.5 | A05 Injection | — | V1.2 Injection Prevention ; V5.2 File Upload and Content | WSTG-INPV-07, WSTG-BUSL-09 | A.8.28 | Art. 32 | 6.2.4 | Partiel |
| F11 | SSRF potentielle sur `/profile/image/url` (callback non observé) | Moyen | 5.4 | A01 Broken Access Control (SSRF rattachée en 2025) | API7 Server Side Request Forgery (SSRF) | V1.3 Sanitization | WSTG-INPV-19 | A.8.9, A.8.28 | Art. 32 | 6.2.4 | Partiel |
| F12 | Réponse de sécurité devinée + reset sans verrouillage | Critique | 9.1 | A07 Authentication Failures | API2 Broken Authentication | V6.4 Authentication Factor Lifecycle and Recovery | WSTG-ATHN-09 | A.8.28, A.8.29 | Art. 32 | 8.3 | Confirmé |
| F13 | Question de sécurité accessible sans authentification | Moyen | 5.3 | A07 Authentication Failures | API2 Broken Authentication | V6.4 Authentication Factor Lifecycle and Recovery | WSTG-ATHN-08 | A.8.28 | Art. 32 | 8.3 | Confirmé |
| F14 | Origine wildcard sur les API | Moyen | 5.3 | A02 Security Misconfiguration | API8 Security Misconfiguration | V3.5 Browser Origin Separation | WSTG-CLNT-07 | A.8.9 | Art. 32 | 6.2.4 | Confirmé |
| F15 | HSTS, CSP, Referrer-Policy, COOP, CORP absents | Moyen | 5.3 | A02 Security Misconfiguration | API8 Security Misconfiguration | V3.4 Browser Security Mechanism Headers | WSTG-CONF-07, WSTG-CONF-02 | A.8.9 | Art. 32 | 6.2.4 | Confirmé |
| F16 | Stacktraces et `SQLITE_ERROR` renvoyés au client | Moyen | 5.3 | A10 Mishandling of Exceptional Conditions | API8 Security Misconfiguration | V16.5 Error Handling | WSTG-ERRH-01, WSTG-ERRH-02 | A.8.9, A.8.28 | Art. 32 | 6.2.4 | Confirmé |
| F17 | `/ftp`, `/support/logs`, `/metrics`, `/api-docs` exposés | Moyen | 5.3 | A02 Security Misconfiguration | API9 Improper Inventory Management | V13.4 Unintended Information Leakage | WSTG-CONF-04, WSTG-CONF-05 | A.8.9 | Art. 32 | 6.2.4 | Confirmé |
| F18 | Quantité négative acceptée, commande de panier vide | Moyen | 4.3 | A06 Insecure Design | API6 Unrestricted Access to Sensitive Business Flows | V2.3 Business Logic Security | WSTG-BUSL-01, WSTG-BUSL-06 | A.8.26, A.8.28 | Art. 25, Art. 32 | 6.2.4 | Confirmé |
| F19 | Coupon dérivé accepté avec remise de 10 % | Moyen | 4.3 | A06 Insecure Design | API6 Unrestricted Access to Sensitive Business Flows | V2.3 Business Logic Security ; V11.5 Random Values | WSTG-BUSL-01 | A.8.26, A.8.28 | Art. 25, Art. 32 | 6.2.4 | Confirmé |

## 2. Synthèse par sévérité et statut

| Sévérité (CVSS v3.1) | Confirmés | Partiels | Hypothèse | Total |
|---|---:|---:|---:|---:|
| Critique | 2 | 0 | 0 | 2 |
| Élevé | 1 | 1 | 0 | 2 |
| Moyen | 13 | 2 | 0 | 15 |
| Faible | 0 | 0 | 0 | 0 |
| **Total** | **16** | **3** | **0** | **19** |

## 3. Lecture

- Les **16 constats confirmés** couvrent A01, A02, A05, A06, A07 et A10 du Top 10 2025, ainsi que API1, API2, API3, API4, API5, API6, API8 et API9.
- **F02** (SQLi sur la recherche) est partiel : les erreurs SQL sont démontrées, mais l'extraction UNION ne l'est pas. **F10** (XXE) est partiel : le rejeu actuel retourne `410` sans contenu malgré une ancienne preuve brute. **F11** (SSRF) est partiel : le vecteur est identifié, mais aucun callback n'a été observé. **F19** (coupon) est confirmé par une remise de 10 %.
- Les colonnes ISO 27001 / RGPD / PCI DSS indiquent les contrôles principalement concernés ; elles ne constituent pas une certification de conformité.

## 4. Contrôle négatif

| ID | Constat | Référentiels | Statut | Preuves |
|---|---|---|---|---|
| F20 | TRACE non réflexif ; XSS stocké non démontré | WSTG-CONF-06, WSTG-INPV-01/02 ; V1.2 ; V3.4 | Contrôle négatif | R3_08, R2_02 |

