# Index des constats d'audit — OWASP Juice Shop v20.5.0 (lab local 127.0.0.1:3000)

**Date de l'audit** : 2 décembre 2026 (preuves horodatées) — **Version du rapport** : 1.1 (10 décembre 2026)  
**Cible** : `http://127.0.0.1:3000` — OWASP Juice Shop v20.5.0, Node.js 22, base SQLite  
**Méthode** : OWASP WSTG 4.2, ASVS 5.0.0, OWASP Top 10:2025, OWASP API Top 10:2023  
**Outillage** : scripts Python (`requests`) pour les preuves brutes reproductibles ; Burp Suite / Caido pour le rejeu GUI (captures à compléter par l'auditeur — voir `walkthrough/burp_caido_walkthrough.md`)

> **Périmètre et honnêteté du décompte.** 19 vulnérabilités sont documentées. **16 sont confirmées** par une preuve serveur reproductible. **F02 (SQLi) et F11 (SSRF) sont partiellement confirmées** : pour F02, les erreurs SQL sont démontrées mais l'extraction UNION ne l'est pas ; pour F11, le vecteur est identifié mais aucun callback vers un listener n'a été observé. **F19 (coupon) est une hypothèse non confirmée** : le code testé était invalide. Ces trois constats sont exclus du décompte des vulnérabilités confirmées et présentés comme limites/à finaliser. Le contrôle négatif F20 ne compte pas comme vulnérabilité.

## 1. Constats confirmés (16)

| ID | Constat | OWASP Top 10 2025 | API Top 10 2023 | CVSS v3.1 | Score | Sévérité | Statut | Preuves |
|----|---------|-------------------|-----------------|-----------|-------|----------|--------|---------|
| F01 | SQLi sur /rest/user/login (`' OR 1=1--` → admin) | A05 Injection | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critique | Confirmé | T06_contournement_authentification.txt, T06_temoin_authentification.txt, R2_10_jeton_apres_logout.txt |
| F12 | Réponse de sécurité devinée + reset sans verrouillage | A07 Authentication Failures | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | Critique | Confirmé | R2_04_reinitialisation_mdp.txt, R3_07_reset_password_jim.txt |
| F03 | JWT forgé avec algorithme `none` accepté | A07 Authentication Failures | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` | 8.2 | Élevé | Confirmé | R2_07_jwt_alg_none.txt, R3_05_jwt_alg_none.txt |
| F04 | Réutilisation du jeton après logout | A07 Authentication Failures | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` | 5.4 | Moyen | Confirmé | R2_10, T04_reutilisation_du_jeton_apres_logout.txt |
| F05 | BOLA panier + BFLA annuaire (`/api/Users`) | A01 Broken Access Control | API1 BOLA ; API5 BFLA | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | Moyen | Confirmé | T05_bola_panier_d_un_autre_utilisateur.txt, T05_bola_lecture_article_panier.txt, T05_bola_fiche_utilisateur.txt, T05_bfla_liste_des_utilisateurs.txt, R2_10 |
| F06 | Modification d'un item de panier tiers via `/api/BasketItems/:id` | A01 Broken Access Control | API1 Broken Object Level Authorization (BOLA) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen | Confirmé | R2_08_bola_panier_tiers.txt, R3_06_bola_item_panier.txt |
| F07 | Champ `role` contrôlable à l'inscription | A01 Broken Access Control | API3 Broken Object Property Level Authorization | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen | Confirmé | T02_mass_assignment_role_admin.txt |
| F08 | Politique de mot de passe absente (`1` accepté) | A07 Authentication Failures | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen | Confirmé | T02_inscription_mot_de_passe_faible.txt |
| F09 | 15 échecs en ~0,3 s, aucun 429 | A07 Authentication Failures | API2 Broken Authentication ; API4 Unrestricted Resource Consumption | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Moyen | Confirmé | T03_limitation_des_tentatives.txt |
| F10 | Entité externe XML résolue (lecture de `/etc/passwd`) | A05 Injection | — | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | Moyen | Confirmé | T09_upload_xml_avec_entite_externe.txt |
| F13 | Question de sécurité accessible sans authentification | A07 Authentication Failures | API2 Broken Authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen | Confirmé | T03_question_secrete_d_un_tiers.txt, R3_07 |
| F14 | Origine wildcard sur les API | A02 Security Misconfiguration | API8 Security Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen | Confirmé | T11_cors_api_publique.txt, T11_cors_preflight_login.txt |
| F15 | HSTS, CSP, Referrer-Policy, COOP, CORP absents | A02 Security Misconfiguration | API8 Security Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen | Confirmé | T01_en_tetes_page_d_accueil.txt, T01_en_tetes_api_produits.txt |
| F16 | Stacktraces et `SQLITE_ERROR` renvoyés au client | A10 Mishandling of Exceptional Conditions | API8 Security Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen | Confirmé | T11_erreur_500_commandes.txt, T11_erreur_json_malforme.txt, T09_upload_xml_avec_entite_externe.txt |
| F17 | `/ftp`, `/support/logs`, `/metrics`, `/api-docs` exposés | A02 Security Misconfiguration | API9 Improper Inventory Management | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Moyen | Confirmé | T08_listing_repertoire_ftp.txt, T08_journaux_exposes.txt, T11_endpoint_metrics.txt, T11_documentation_api.txt |
| F18 | Quantité négative acceptée, commande de panier vide | A06 Insecure Design | API6 Unrestricted Access to Sensitive Business Flows | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen | Confirmé | T12_quantite_negative.txt, T12_commande_panier_vide.txt, T12_verification_quantite.txt |

## 2. Constats partiels (2)

| ID | Constat | OWASP Top 10 2025 | API Top 10 2023 | CVSS v3.1 | Score | Sévérité | Statut | Preuves |
|----|---------|-------------------|-----------------|-----------|-------|----------|--------|---------|
| F02 | SQLi potentielle sur `/rest/products/search` (extraction non démontrée) | A05 Injection | — | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | Élevé (potentiel) | Partiel | T06_erreur_sql_recherche.txt, T06_injection_booleenne_vrai.txt, T06_injection_booleenne_faux.txt, R2_05, R3_02 |
| F11 | SSRF potentielle sur `/profile/image/url` (callback non observé) | A01 Broken Access Control (SSRF rattachée en 2025) | API7 Server Side Request Forgery (SSRF) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L` | 5.4 | Moyen | Partiel | R2_06_ssrf_listener.txt, R3_04_ssrf_url_utilisateur.txt |

## 3. Hypothèse non confirmée (1)

| ID | Constat | OWASP Top 10 2025 | API Top 10 2023 | CVSS v3.1 | Score | Sévérité | Statut | Preuves |
|----|---------|-------------------|-----------------|-----------|-------|----------|--------|---------|
| F19 | Coupon Z85 prévisible — test invalide, à refaire (`l}6D#hz3Tq`) | A06 Insecure Design | API6 Unrestricted Access to Sensitive Business Flows | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 | Moyen (hypothèse) | Non confirmé | R2_03_coupon_valide.txt, R3_03_coupon_z85.txt, T12_coupon_obsolete.txt |

## 4. Répartition

| Sévérité (CVSS v3.1) | Confirmés | Partiels | Hypothèse | Total |
|---|---:|---:|---:|---:|
| Critique | 2 | 0 | 0 | 2 |
| Élevé | 1 | 1 | 0 | 2 |
| Moyen | 13 | 1 | 1 | 15 |
| Faible | 0 | 0 | 0 | 0 |
| **Total** | **16** | **2** | **1** | **19** |

**Lecture** : le risque confirmé est dominé par deux constats critiques (F01 contournement d'authentification, F12 réinitialisation du compte `jim`) et un constat élevé (F03 JWT `alg=none`). Les 13 constats moyens confirmés portent sur le contrôle d'accès (F05, F06), l'authentification (F04, F08, F09, F13), l'injection XXE (F10), la configuration (F14, F15, F16, F17) et la logique métier (F18).

## 5. Contrôles négatifs (non vulnérables dans le périmètre testé)

- **TRACE** : non réflexif (redirection vers la page d'accueil) — voir `R3_08_trace.txt`.
- **XSS stocké via commentaires** : le commentaire est neutralisé (stocké vide : `comment: ""`) par le nettoyage HTML et le CAPTCHA — voir `R2_02_stockage_commentaire_xss.txt`. Le test ne couvre que ce vecteur ; les autres surfaces de saisie restent à tester au navigateur.
- **Réinitialisation sur les comptes auditeurs** : aucun n'a de réponse de sécurité configurée ; le test positif a été réalisé sur le compte démo `jim` (réponse `Samuel`).

## 6. Méthode de cotation

Les scores CVSS v3.1 sont calculés avec l'implémentation de la formule officielle FIRST (`audit/scripts/audit_lib.py`, fonction `cvss31`), vérifiée sur les vecteurs de référence (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8 ; `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → 7.5). Les 19 vecteurs ont été recalculés lors de la revue qualité du 10 décembre 2026 : tous sont cohérents avec les scores affichés. La règle d'arrondi officielle (roundup au dixième supérieur) est appliquée.

**Seuils qualitatifs CVSS v3.1** : Critique 9.0–10.0 ; Élevé 7.0–8.9 ; Moyen 4.0–6.9 ; Faible 0.1–3.9. Les fiches F07–F10 (6.5) sont des constats **Moyens** ; F18 (4.3) est **Moyen**. Les libellés ont été corrigés lors de la revue.

## 7. Preuves brutes

Répertoire `audit/evidence/` : 73 fichiers (première passe T01–T12, deuxième passe R2_*, troisième passe R3_*). Chaque preuve contient la requête HTTP brute, la réponse, la date, la cible et le verdict. Les preuves sont référencées dans le journal consolidé (`audit/journal_tests.md`).

## 8. Limites

- **F02** : l'extraction UNION n'est pas démontrée ; le payload doit être ajusté au nombre de colonnes et rejoué.
- **F11** : aucun callback vers le listener ; la preuve réseau doit être produite avec Burp Collaborator, Caido ou un listener contrôlé.
- **F19** : le code testé (`l$G<-hz3Tq`) ne correspond pas à `DEC26-10` (encodage correct : `l}6D#hz3Tq`) ; le test doit être refait.
- **Captures GUI Burp/Caido** : non encore intégrées ; le walkthrough décrit les manipulations à reproduire.
- **Sessions de test** : certaines preuves T05 contiennent un cookie résiduel de la session administrateur ; le rejeu GUI doit utiliser deux profils de navigateur distincts pour lever toute ambiguïté. Les preuves R2_08, R3_06 et R2_10 sont, elles, produites avec des sessions propres.
- **Re-test après remédiation** : non réalisé à ce stade ; le plan de remédiation définit les critères de vérification.

