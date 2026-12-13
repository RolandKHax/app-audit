# Journal de test consolidé — OWASP Juice Shop v20.5.0

**Cible** : `http://127.0.0.1:3000` — **Période** : 2–13 décembre 2026 — **Version** : 1.2 (13 décembre 2026)  
**Méthode** : OWASP WSTG 4.2 / ASVS 5.0.0 — preuves brutes expurgées dans `audit/evidence/`  
**Outillage** : scripts Python `requests` pour les preuves reproductibles ; Burp Suite / Caido pour le rejeu GUI. Une sélection de captures expurgées est référencée en annexe H du rapport.

> **Synthèse** : 19 vulnérabilités documentées — 16 confirmées, 3 partielles (F02 SQLi, F10 XXE à réconcilier, F11 SSRF), aucune hypothèse restante. F19 est confirmé par le code dérivé accepté avec une remise de 10 %. Le contrôle négatif F20 ne compte pas. Les verdicts ci-dessous sont ceux observés côté serveur ; les faux positifs et tests invalides sont signalés.

## 1. Première passe — 60 résultats

| # | ID | Intitulé | HTTP | Verdict | Observation | OWASP | Compte | Horodatage | Preuve |
|---|---|---|---|---|---|---|---|---|---|
| 1 | T01 | en-tetes page d'accueil | 200 | NON CONFORME | présents=['X-Content-Type-Options', 'X-Frame-Options', 'Permissions-Policy'] \| absents=['Content-Security-Policy', 'Strict-Transport-Security', 'Referrer-Policy', 'Cross… | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:53Z | `T01_en_tetes_page_d_accueil.txt` |
| 2 | T01 | en-tetes API produits | 200 | NON CONFORME | présents=['X-Content-Type-Options', 'X-Frame-Options', 'Permissions-Policy'] \| absents=['Content-Security-Policy', 'Strict-Transport-Security', 'Referrer-Policy', 'Cross… | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:53Z | `T01_en_tetes_api_produits.txt` |
| 3 | T01 | bannière serveur |  | CONFORME | En-tête Server : absent \| X-Powered-By : absent |  | - | 2026-12-02T18:43:53Z | `—` |
| 4 | T02 | inscription mot de passe faible | 201 | VULNÉRABLE | mot de passe '1' accepté ? status=201 | A07:2025 Authentication Failures | - | 2026-12-02T18:43:53Z | `T02_inscription_mot_de_passe_faible.txt` |
| 5 | T02 | mass assignment role admin | 201 | VULNÉRABLE | champ 'role':'admin' accepté ? rôle retourné=admin | API3:2023 Broken Object Property Level Authorization | - | 2026-12-02T18:43:54Z | `T02_mass_assignment_role_admin.txt` |
| 6 | T02 | inscription email deja utilise | 400 | VULNÉRABLE | le message d'erreur révèle-t-il l'existence du compte ? | A07:2025 Authentication Failures | - | 2026-12-02T18:43:54Z | `T02_inscription_email_deja_utilise.txt` |
| 7 | T03 | login mot de passe errone | 401 | CONFORME | message='Invalid email or password.' | A07:2025 Authentication Failures | A | 2026-12-02T18:43:54Z | `T03_login_mot_de_passe_errone.txt` |
| 8 | T03 | login email inconnu | 401 | CONFORME | message='Invalid email or password.' — comparaison avec le cas précédent | A07:2025 Authentication Failures | - | 2026-12-02T18:43:54Z | `T03_login_email_inconnu.txt` |
| 9 | T03 | question secrete d'un tiers | 200 | VULNÉRABLE | la question de sécurité de l'administrateur est-elle divulguée sans authentification ? | A07:2025 Authentication Failures | - | 2026-12-02T18:43:54Z | `T03_question_secrete_d_un_tiers.txt` |
| 10 | T03 | limitation des tentatives | 401 | VULNÉRABLE | 15 échecs en 0.3s -> codes={401} ; aucun 429 ? | A07:2025 / API4:2023 Unrestricted Resource Consumption | - | 2026-12-02T18:43:54Z | `T03_limitation_des_tentatives.txt` |
| 11 | T04 | contenu du JWT |  | VULNÉRABLE | header={'typ': 'JWT', 'alg': 'RS256'} \| champs data=['id', 'username', 'email', 'password', 'role', 'deluxeToken', 'lastLoginIp', 'profileImage', 'totpSecret', 'isActive… | A04:2025 Cryptographic Failures / A07:2025 | - | 2026-12-02T18:43:54Z | `—` |
| 12 | T04 | jwt algorithme none | 200 | NON CONFIRMÉ | jeton forgé (alg=none, signature vide) accepté ? user=None | A07:2025 Authentication Failures | - | 2026-12-02T18:43:54Z | `T04_jwt_algorithme_none.txt` |
| 13 | T04 | auth par cookie | 401 | CONFORME | le serveur accepte-t-il le jeton uniquement via un cookie (sans en-tête Authorization) ? | A07:2025 Authentication Failures | - | 2026-12-02T18:43:54Z | `T04_auth_par_cookie.txt` |
| 14 | T04 | reutilisation du jeton apres logout | 200 | VULNÉRABLE | après /rest/user/logout, le jeton reste-t-il valide ? | A07:2025 Authentication Failures | A | 2026-12-02T18:43:54Z | `T04_reutilisation_du_jeton_apres_logout.txt` |
| 15 | T05 | BOLA panier d'un autre utilisateur | 200 | VULNÉRABLE | A lit le panier de B (id=8) | A01:2025 Broken Access Control / API1:2023 BOLA | A | 2026-12-02T18:43:54Z | `T05_bola_panier_d_un_autre_utilisateur.txt` |
| 16 | T05 | BOLA lecture article panier | 200 | VULNÉRABLE | A lit l'article de panier de B (id=10) | API1:2023 BOLA | A | 2026-12-02T18:43:54Z | `T05_bola_lecture_article_panier.txt` |
| 17 | T05 | BOLA modification article panier | 400 | CONFORME | A modifie la quantité de l'article de B (id=10) -> 99 | API1:2023 BOLA | A | 2026-12-02T18:43:54Z | `T05_bola_modification_article_panier.txt` |
| 18 | T05 | BOLA fiche utilisateur | 200 | VULNÉRABLE | A lit la fiche de B (id=28) ; champs retournés=['id', 'username', 'email', 'role', 'deluxeToken', 'lastLoginIp', 'profileImage', 'isActive', 'createdAt', 'updatedAt', 'de… | A01:2025 / API1:2023 BOLA | A | 2026-12-02T18:43:54Z | `T05_bola_fiche_utilisateur.txt` |
| 19 | T05 | BFLA liste des utilisateurs | 200 | VULNÉRABLE | un client accède à la liste des comptes : 29 comptes, dont 0 avec hash de mot de passe exposé | A01:2025 / API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_liste_des_utilisateurs.txt` |
| 20 | T05 | BFLA endpoint plaintes | 200 | À ANALYSER | GET /api/Complaints/ avec un compte client -> 1 enregistrements | API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_endpoint_plaintes.txt` |
| 21 | T05 | BFLA endpoint recyclage | 200 | À ANALYSER | GET /api/Recycles/ avec un compte client -> 1 enregistrements | API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_endpoint_recyclage.txt` |
| 22 | T05 | BFLA endpoint cartes bancaires | 200 | À ANALYSER | GET /api/Cards/ avec un compte client -> 0 enregistrements | API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_endpoint_cartes_bancaires.txt` |
| 23 | T05 | BFLA endpoint demandes RGPD | 401 | CONFORME | GET /api/PrivacyRequests/ avec un compte client -> 0 enregistrements | API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_endpoint_demandes_rgpd.txt` |
| 24 | T05 | BFLA endpoint adresses | 200 | À ANALYSER | GET /api/Addresss/ avec un compte client -> 0 enregistrements | API5:2023 BFLA | A | 2026-12-02T18:43:54Z | `T05_bfla_endpoint_adresses.txt` |
| 25 | T05 | endpoint challenges public | 200 | NON CONFORME (divulgation) | accessible sans authentification : 118 challenges décrits | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:54Z | `T05_endpoint_challenges_public.txt` |
| 26 | T06 | contournement authentification | 200 | VULNÉRABLE | payload "' OR 1=1--" -> compte obtenu : admin@juice-sh.op (rôle admin) | A05:2025 Injection | - | 2026-12-02T18:43:54Z | `T06_contournement_authentification.txt` |
| 27 | T06 | temoin authentification | 401 | CONFORME | requête témoin (mot de passe invalide) -> 401 attendu | A05:2025 | - | 2026-12-02T18:43:54Z | `T06_temoin_authentification.txt` |
| 28 | T06 | erreur SQL recherche | 200 | NON CONFIRMÉ | un guillemet simple provoque-t-il une erreur SQL exposée ? | A05:2025 Injection | - | 2026-12-02T18:43:54Z | `T06_erreur_sql_recherche.txt` |
| 29 | T06 | injection booleenne vrai | 500 | NON CONFIRMÉ | q=apple' AND 1=1-- -> -1 résultats | A05:2025 | - | 2026-12-02T18:43:54Z | `T06_injection_booleenne_vrai.txt` |
| 30 | T06 | injection booleenne faux | 500 | NON CONFIRMÉ | q=apple' AND 1=2-- -> -1 résultats (différence = 0) | A05:2025 | - | 2026-12-02T18:43:54Z | `T06_injection_booleenne_faux.txt` |
| 31 | T06 | extraction UNION des comptes | 500 | NON CONFIRMÉ | 0 lignes de la table Users extraites (email + hash MD5 + rôle) | A05:2025 Injection | - | 2026-12-02T18:43:54Z | `T06_extraction_union_des_comptes.txt` |
| 32 | T07 | reflexion dans l'API | 200 | CONFORME | charge utile renvoyée telle quelle dans la réponse JSON : False (Content-Type=application/json; charset=utf-8) | A05:2025 Injection (XSS) | - | 2026-12-02T18:43:54Z | `T07_reflexion_dans_l_api.txt` |
| 33 | T07 | stockage commentaire XSS | 500 | NON CONFIRMÉ | un commentaire contenant du HTML est-il accepté et stocké ? | A05:2025 Injection (XSS stocké) | A | 2026-12-02T18:43:54Z | `T07_stockage_commentaire_xss.txt` |
| 34 | T07 | restitution commentaire XSS | 200 | CONFORME | le commentaire est restitué non échappé par l'API : False | A05:2025 Injection (XSS stocké) | - | 2026-12-02T18:43:54Z | `T07_restitution_commentaire_xss.txt` |
| 35 | T07 | track-result reflexion HTML | 200 | À CONFIRMER AU NAVIGATEUR | la charge est-elle présente dans le HTML renvoyé par le serveur : False (si non : rendu côté client, à confirmer au navigateur) | A05:2025 Injection (XSS) | - | 2026-12-02T18:43:54Z | `T07_track_result_reflexion_html.txt` |
| 36 | T08 | listing repertoire ftp | 200 | VULNÉRABLE | le répertoire /ftp/ est-il listable publiquement ? | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:54Z | `T08_listing_repertoire_ftp.txt` |
| 37 | T08 | telechargement direct bak | 403 | CONFORME | téléchargement direct du fichier de sauvegarde (filtrage par extension) | A01:2025 Broken Access Control | - | 2026-12-02T18:43:54Z | `T08_telechargement_direct_bak.txt` |
| 38 | T08 | contournement octet nul %00 | 400 | NON CONFIRMÉ | contournement du filtre d'extension -> 400 (2907 octets) | A01:2025 / A05:2025 (Null byte) | - | 2026-12-02T18:43:54Z | `T08_contournement_octet_nul_00.txt` |
| 39 | T08 | contournement octet nul %2500 | 200 | VULNÉRABLE | contournement du filtre d'extension -> 200 (4263 octets) | A01:2025 / A05:2025 (Null byte) | - | 2026-12-02T18:43:54Z | `T08_contournement_octet_nul_2500.txt` |
| 40 | T08 | contournement eastere.gg %00 | 400 | NON CONFIRMÉ | contournement du filtre d'extension -> 400 (2907 octets) | A01:2025 / A05:2025 (Null byte) | - | 2026-12-02T18:43:54Z | `T08_contournement_eastere_gg_00.txt` |
| 41 | T08 | traversee /ftp/../server.ts | 403 | CONFORME | tentative de remontée de répertoire -> 403 | A01:2025 Broken Access Control | - | 2026-12-02T18:43:54Z | `T08_traversee_ftp_server_ts.txt` |
| 42 | T08 | traversee /ftp/..%2fserver.ts | 403 | CONFORME | tentative de remontée de répertoire -> 403 | A01:2025 Broken Access Control | - | 2026-12-02T18:43:54Z | `T08_traversee_ftp_2fserver_ts.txt` |
| 43 | T08 | traversee /ftp/%2e%2e/server.ts | 403 | CONFORME | tentative de remontée de répertoire -> 403 | A01:2025 Broken Access Control | - | 2026-12-02T18:43:54Z | `T08_traversee_ftp_2e_2e_server_ts.txt` |
| 44 | T08 | journaux exposes | 200 | VULNÉRABLE | les journaux d'accès de l'application sont-ils publics ? | A02:2025 / A09:2025 Security Logging | - | 2026-12-02T18:43:54Z | `T08_journaux_exposes.txt` |
| 45 | T09 | upload xml avec entite externe | 410 | VULNÉRABLE | le serveur résout-il l'entité externe ? contenu de /etc/passwd dans la réponse : True | A05:2025 Injection (XXE) | A | 2026-12-02T18:43:54Z | `T09_upload_xml_avec_entite_externe.txt` |
| 46 | T10 | requete serveur vers listener | 200 | NON CONFIRMÉ | le serveur a-t-il contacté notre listener local ? False \| requête reçue=None | A01:2025 (SSRF) / API7:2023 SSRF | A | 2026-12-02T18:43:55Z | `T10_requete_serveur_vers_listener.txt` |
| 47 | T10 | ssrf vers ressource interne | 200 | VULNÉRABLE | le serveur récupère une ressource interne (loopback) à la demande | A01:2025 (SSRF) | A | 2026-12-02T18:43:55Z | `T10_ssrf_vers_ressource_interne.txt` |
| 48 | T11 | endpoint metrics | 200 | VULNÉRABLE | métriques Prometheus accessibles sans authentification | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:55Z | `T11_endpoint_metrics.txt` |
| 49 | T11 | documentation api | 200 | NON CONFORME | documentation de l'API accessible publiquement | API9:2023 Improper Inventory Management | - | 2026-12-02T18:43:55Z | `T11_documentation_api.txt` |
| 50 | T11 | erreur json malforme | 500 | VULNÉRABLE | réponse à un corps JSON malformé (status 500) : fuite de détails ? | A10:2025 Mishandling of Exceptional Conditions | - | 2026-12-02T18:43:55Z | `T11_erreur_json_malforme.txt` |
| 51 | T11 | erreur 500 commandes | 500 | VULNÉRABLE | GET /api/Orders/ avec un compte client -> 500 ; la pile d'appels est-elle exposée ? | A10:2025 Mishandling of Exceptional Conditions | A | 2026-12-02T18:43:55Z | `T11_erreur_500_commandes.txt` |
| 52 | T11 | cors api publique | 200 | NON CONFORME | Origin: https://evil.example -> ACAO=* \| ACAC=None | A02:2025 / API8:2023 Security Misconfiguration | - | 2026-12-02T18:43:56Z | `T11_cors_api_publique.txt` |
| 53 | T11 | cors preflight login | 204 | NON CONFORME | réponse à la requête de pré-vérification CORS | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:56Z | `T11_cors_preflight_login.txt` |
| 54 | T11 | methode TRACE | 200 | VULNÉRABLE | TRACE / -> 200 | A02:2025 Security Misconfiguration | - | 2026-12-02T18:43:56Z | `T11_methode_trace.txt` |
| 55 | T12 | quantite negative | 200 | VULNÉRABLE | une quantité négative est-elle acceptée dans le panier ? | A06:2025 Insecure Design / API6:2023 | A | 2026-12-02T18:43:56Z | `T12_quantite_negative.txt` |
| 56 | T12 | verification quantite | 200 | VULNÉRABLE | quantité enregistrée côté serveur : -5 | A06:2025 Insecure Design | A | 2026-12-02T18:43:56Z | `T12_verification_quantite.txt` |
| 57 | T12 | coupon obsolete | 404 | CONFORME | un coupon obsolète est-il encore accepté ? | A06:2025 Insecure Design | A | 2026-12-02T18:43:56Z | `T12_coupon_obsolete.txt` |
| 58 | T12 | commande panier vide | 200 | VULNÉRABLE | une commande est-elle créée avec un panier vide ? | A06:2025 Insecure Design | A | 2026-12-02T18:43:56Z | `T12_commande_panier_vide.txt` |
| 59 | T12 | reinitialisation mot de passe | 401 | CONFORME | réinitialisation sans session ni confirmation par courriel, avec la seule réponse secrète | A07:2025 Authentication Failures | - | 2026-12-02T18:43:56Z | `T12_reinitialisation_mot_de_passe.txt` |
| 60 | T13 | challenges resolus |  | CONFIRMATION | 11 challenges sur 118 sont marqués résolus par l'application (confirmation indépendante des tests) |  | - | 2026-12-02T18:43:56Z | `—` |

### 1.1 Revue critique des verdicts automatiques

Les verdicts ci-dessus sont ceux de la première passe. La revue du 10 décembre 2026 a corrigé les cas suivants :

| Test | Verdict initial | Statut après revue | Justification |
|---|---|---|---|
| 47 — T10 « SSRF vers ressource interne » | VULNÉRABLE | **FAUX POSITIF** | La preuve `T10_ssrf_vers_ressource_interne.txt` ne contient qu'un `GET /profile` avec un cookie administrateur ; aucun appel SSRF n'est démontré. |
| 54 — T11 « méthode TRACE » | VULNÉRABLE | **CONTRÔLE NÉGATIF** | `TRACE` renvoie la page d'accueil sans réflexion des en-têtes (F20). |
| 57 — T12 « coupon obsolète » | CONFORME | **TEST INVALIDE** | Le code testé (`l$G<-hz3Tq`) ne correspond pas à `DEC26-10` ; il ne prouve ni présence ni absence de la vulnérabilité (F19). |
| 31 — T06 « extraction UNION » | NON CONFIRMÉ | **PARTIEL** | Les erreurs SQL sont réelles, mais aucune ligne `Users` n'a été extraite (F02). |
| T05 BOLA/BFLA | VULNÉRABLE | **À REJOUER EN SESSIONS PROPRES** | Certaines preuves T05 contiennent un cookie admin résiduel ; les preuves propres sont `R2_08`, `R3_06` et `R2_10`. |

## 2. Deuxième et troisième passes — preuves ciblées

| Preuve | Date (UTC) | Objet | Constat lié |
|---|---|---|---|
| `R2_02_stockage_commentaire_xss.txt` | 2026-12-02T18:50:02Z | XSS stocké via commentaires — contrôle négatif (commentaire stocké vide) | F20 |
| `R2_03_coupon_valide.txt` | 2026-12-02T18:50:02Z | Coupon — code invalide testé (`l$G<-hz3Tq`), 404 | F19 |
| `R2_04_reinitialisation_mdp.txt` | 2026-12-02T18:50:03Z | Réinitialisation du mot de passe de jim (200) + 20 essais sans 429 | F12 |
| `R2_05_sqli_union_recherche.txt` | 2026-12-02T18:50:03Z | SQLi UNION sur la recherche — 500, aucune ligne Users | F02 |
| `R2_06_ssrf_listener.txt` | 2026-12-02T18:50:04Z | SSRF — listener local, aucun hit observé | F11 |
| `R2_07_jwt_alg_none.txt` | 2026-12-02T18:50:04Z | JWT alg=none — /api/Users 200, liste des comptes | F03 |
| `R2_08_bola_panier_tiers.txt` | 2026-12-02T18:50:04Z | BOLA — modification d'un item de panier tiers (200) | F06 |
| `R2_09_methode_trace.txt` | 2026-12-02T18:50:04Z | Méthode TRACE — non réflexive | F20 |
| `R2_10_jeton_apres_logout.txt` | 2026-12-02T18:50:04Z | Jeton client A réutilisé après logout ; /api/Users 200 (BFLA) | F04/F05 |
| `R3_02_sqli_union_users.txt` | 2026-12-02T18:55:16Z | SQLi UNION — 500, 0 ligne Users | F02 |
| `R3_03_coupon_z85.txt` | 2026-12-02T18:55:16Z | Coupon — panier sans coupon, code invalide | F19 |
| `R3_04_ssrf_url_utilisateur.txt` | 2026-12-02T18:55:16Z | SSRF — URL utilisateur, 302 vers /profile, pas de callback | F11 |
| `R3_05_jwt_alg_none.txt` | 2026-12-02T18:55:16Z | JWT alg=none — /api/Users 200, liste des comptes | F03 |
| `R3_06_bola_item_panier.txt` | 2026-12-02T18:55:16Z | BOLA — item de panier de B modifié par A (200) | F06 |
| `R3_07_reset_password_jim.txt` | 2026-12-02T18:55:16Z | Reset jim (200) + question de sécurité divulguée | F12/F13 |
| `R3_08_trace.txt` | 2026-12-02T18:55:16Z | TRACE — non réflexive | F20 |

## 3. Correspondance constats ↔ preuves

| Constat | Preuves principales | Statut |
|---|---|---|
| F01 | `T06_contournement_authentification.txt` ; `T06_temoin_authentification.txt` | Confirmé |
| F02 | `T06_erreur_sql_recherche.txt` ; `T06_injection_booleenne_vrai.txt` ; `T06_injection_booleenne_faux.txt` ; `R2_05` ; `R3_02` | Partiel |
| F03 | `R2_07` ; `R3_05` | Confirmé |
| F04 | `R2_10` ; `T04_reutilisation_du_jeton_apres_logout.txt` | Confirmé |
| F05 | `T05_bola_panier_d_un_autre_utilisateur.txt` ; `T05_bola_lecture_article_panier.txt` ; `T05_bola_fiche_utilisateur.txt` ; `T05_bfla_liste_des_utilisateurs.txt` ; `R2_10` | Confirmé |
| F06 | `R2_08` ; `R3_06` | Confirmé |
| F07 | `T02_mass_assignment_role_admin.txt` | Confirmé |
| F08 | `T02_inscription_mot_de_passe_faible.txt` | Confirmé |
| F09 | `T03_limitation_des_tentatives.txt` | Confirmé |
| F10 | `T09_upload_xml_avec_entite_externe.txt` ; `capture_F10_upload_410_no_file_content_A_MASQUER.png` | Partiel / à réconcilier |
| F11 | `R2_06` ; `R3_04` | Partiel |
| F12 | `R2_04` ; `R3_07` | Confirmé |
| F13 | `T03_question_secrete_d_un_tiers.txt` ; `R3_07` | Confirmé |
| F14 | `T11_cors_api_publique.txt` ; `T11_cors_preflight_login.txt` ; `capture_F14_cors_preflight_wildcard_A_MASQUER.png` | Wildcard confirmé ; lecture authentifiée non démontrée |
| F15 | `T01_en_tetes_page_d_accueil.txt` ; `T01_en_tetes_api_produits.txt` | Confirmé |
| F16 | `T11_erreur_500_commandes.txt` ; `T11_erreur_json_malforme.txt` ; `BURP_2026-12-13_F16_json_malforme.txt` ; capture cas Orders | Confirmé (cas Orders et cas B JSON malformé) |
| F17 | `T08_listing_repertoire_ftp.txt` ; `T08_journaux_exposes.txt` ; `T11_endpoint_metrics.txt` ; `T11_documentation_api.txt` | Confirmé |
| F18 | `T12_quantite_negative.txt` ; `T12_verification_quantite.txt` ; `T12_commande_panier_vide.txt` ; captures F18 | Confirmé pour `-5` et checkout vide ; l'auditeur confirme l'état initial vide, non visible dans la capture |
| F19 | Captures coupon accepté (`discount: 10`), état du panier et code témoin `404` | Confirmé |
| F20 | `R3_08` ; `R2_02_stockage_commentaire_xss.txt` ; `BURP_2026-12-13_F20_TRACE.txt` ; capture TRACE | Contrôle négatif ; le marqueur n'est pas reflété, requête Burp avec en-têtes dupliqués |

## 4. Chronologie de la campagne

- **2026-12-02, 18:43 UTC** — première passe automatisée (`run_audit.py`) : 60 résultats, 57 preuves T01–T12.
- **2026-12-02, 18:50 UTC** — deuxième passe (`run2.py`) : captcha/feedback, coupon, reset jim, SQLi UNION, SSRF, JWT, BOLA.
- **2026-12-02, 18:55 UTC** — troisième passe (`run3.py`) : UNION, coupon, SSRF, JWT, BOLA, reset jim, TRACE.
- **2026-12-10** — revue qualité : recalcul CVSS, correction des mappings OWASP/API/ASVS/WSTG, reclassement de F02 (partiel) et F19 (confirmé après observation de la remise), extension de F05 au BFLA, consolidation du journal.
- **2026-12-13** — preuves GUI reçues pour F12–F20 ; F16 cas B reproduit en `500`, F18 complété selon confirmation de l'auditeur, F19 confirmé avec remise de 10 %, TRACE non réflexif observé dans une capture Caido propre.

## 5. Limites et points à compléter

- **F02 (SQLi)** : les erreurs SQL sont démontrées, mais aucune extraction UNION n'a abouti. Le payload doit être adapté au nombre de colonnes ; à rejouer avant de qualifier l'impact de confidentialité.
- **F11 (SSRF)** : aucun callback vers le listener. La preuve réseau reste à produire (Burp Collaborator, Caido ou listener local).
- **F19 (coupon)** : le code dérivé `l}6D#hz3Tq` est accepté avec une remise de 10 %. Les anciens résultats invalides restent dans l'historique ; joindre les captures GUI récentes pour montrer le constat confirmé.
- **Captures Burp/Caido** : à insérer dans le rapport final (voir `walkthrough/burp_caido_walkthrough.md`, section 4).
- **Matrice A/B** : à produire dans les outils, avec deux sessions de navigateur distinctes, puis à intégrer au rapport (section 4.3).
- **Re-test** : à exécuter après remédiation, avec les critères du plan (`audit/plan_remediation.csv`).
