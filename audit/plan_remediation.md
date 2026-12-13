# Plan de remédiation priorisé — OWASP Juice Shop v20.5.0

**Date de référence** : 10 décembre 2026. **Règle SLA** : P1 = 7 jours, P2 = 30 jours, P3 = 90 jours.  
**Priorisation** : P1 = criticité CVSS Critique ; P2 = Élevé ou Moyen à impact direct sur les données/l'argent (BOLA/BFLA, XXE, mass assignment, SSRF) ; P3 = autres Moyens (configuration, durcissement, authentification secondaire).

> **Règle de lecture** : seuls les 16 constats confirmés entrent dans le planning ferme. Les constats F02, F11 et F19 font d'abord l'objet d'une action de confirmation ; leur correction n'est planifiée qu'après reproduction.

## 0. Constats à confirmer avant planification

| ID | Constat | Statut | Action de confirmation | Responsable | Échéance |
|---|---|---|---|---|---|
| F02 | SQLi potentielle sur `/rest/products/search` (extraction non démontrée) | Partiel | Payload UNION avec le bon nombre de colonnes ; extraction d'une ligne Users = confirmation. Erreur générique et absence d'extraction = correction. | Développement / API | 2027-01-09 |
| F10 | XXE à réconcilier : rejeu actuel `410` sans contenu, ancienne preuve différente | Partiel | Refaire le test sur la même image/version ; ne retenir la résolution que si une donnée de fichier est retournée. | Développement / API | 2027-01-09 |
| F11 | SSRF potentielle sur `/profile/image/url` (callback non observé) | Partiel | Listener contrôlé : requête reçue = SSRF confirmée ; blocage des adresses internes = corrigé. | Développement / API | 2027-01-09 |

## P1 — Immédiat (7 jours)

| ID | Vulnérabilité | Sévérité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|---|
| F01 | SQLi sur /rest/user/login (`' OR 1=1--` → admin) | Critique | Requêtes paramétrées (Sequelize/ORM) sur tous les accès à la base ; ne jamais concaténer l'e-mail ; retirer les secrets du payload JWT. | Développement / API | 2026-12-17 | Rejouer la requête témoin (401) et la charge (401 attendu) ; vérifier l'absence de jeton admin. |
| F12 | Réponse de sécurité devinée + reset sans verrouillage | Critique | Supprimer les questions de sécurité ; reset par jeton à usage unique, entropie forte, expiration courte, rate-limit et notification. | Développement / Produit | 2026-12-17 | Réponse erronée rejetée, aucun changement de mot de passe ; rate-limit et notification. |

## P2 — Court terme (30 jours)

| ID | Vulnérabilité | Sévérité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|---|
| F03 | JWT forgé avec algorithme `none` accepté | Élevé | Liste blanche d'algorithmes, vérification obligatoire de la signature et des clés ; rejeter `none`. | Développement / API | 2027-01-09 | Jeton `alg=none` rejeté (401/403) ; seuls RS256/HS256 attendus acceptés. |
| F05 | BOLA panier + BFLA annuaire (`/api/Users`) | Moyen | Contrôle d'accès objet et fonctionnel côté serveur ; réserver `/api/Users` aux administrateurs ; tests automatisés avec deux comptes. | Développement / API | 2027-01-09 | Compte A sur panier B : 403/404 attendu ; compte A sur son panier : 200. |
| F06 | Modification d'un item de panier tiers via `/api/BasketItems/:id` | Moyen | Contrôle d'accès objet sur `BasketItems` ; vérifier l'appartenance via la jointure panier/utilisateur. | Développement / API | 2027-01-09 | Compte A sur item B : 403/404 attendu ; quantité inchangée côté B. |
| F07 | Champ `role` contrôlable à l'inscription | Moyen | Liste blanche des champs d'inscription ; ignorer `role`, `isActive`, `deluxeToken` et `id` fournis par le client. | Développement / API | 2027-01-09 | Inscription avec `role=admin` : rôle `customer` forcé ; aucun privilège admin. |
| F19 | Coupon dérivé accepté avec remise de 10 % | Moyen | Générer des coupons imprévisibles, à usage contrôlé et vérifiés côté serveur. | Développement / Produit | 2027-01-09 | Coupon non autorisé rejeté ; coupon émis appliqué une seule fois selon ses règles. |

## P3 — Planifié (90 jours)

| ID | Vulnérabilité | Sévérité | Action corrective | Responsable | Échéance | Vérification |
|---|---|---|---|---|---|---|
| F04 | Réutilisation du jeton après logout | Moyen | Liste de révocation côté serveur (jti) ou jetons courts + refresh token ; invalider à la déconnexion. | Développement / API | 2027-03-10 | Après logout, l'ancien jeton doit être rejeté (401) sur `/api/Users`. |
| F08 | Politique de mot de passe absente (`1` accepté) | Moyen | Politique de mot de passe (longueur, liste de mots interdits, contrôle côté serveur) et MFA pour les comptes sensibles. | Développement / Produit | 2027-03-10 | Mot de passe `1` rejeté (400) ; politique de longueur/complexité appliquée côté serveur. |
| F09 | 15 échecs en ~0,3 s, aucun 429 | Moyen | Rate-limiting par compte et par IP, verrouillage progressif, CAPTCHA adaptatif et alertes. | Développement / Plateforme | 2027-03-10 | Après N échecs : 429/verrouillage progressif ; pas de blocage des utilisateurs légitimes. |
| F13 | Question de sécurité accessible sans authentification | Moyen | Ne pas divulguer la question avant authentification ; supprimer ce mécanisme au profit d'un reset par e-mail. | Développement / Produit | 2027-03-10 | La question n'est plus retournée avant validation d'un facteur légitime. |
| F14 | Origine wildcard sur les API | Moyen | Allowlist d'origines, pas de wildcard avec credentials, en-têtes `Vary: Origin`. | Plateforme / API | 2027-03-10 | Origines autorisées explicitement ; pas de `*` avec credentials. |
| F15 | HSTS, CSP, Referrer-Policy, COOP, CORP absents | Moyen | Ajouter HSTS, CSP restrictive, Referrer-Policy, COOP/CORP ; tester en report-only avant enforcement. | Plateforme / API | 2027-03-10 | Présence et cohérence des en-têtes sur `/` et `/api/*` ; CSP testée sans régression. |
| F16 | Stacktraces et `SQLITE_ERROR` renvoyés au client | Moyen | Gestionnaire d'erreurs centralisé, logs internes uniquement, identifiant de corrélation. | Développement / API | 2027-03-10 | Entrée malformée : réponse générique, pas de stacktrace ni de détail SQL. |
| F17 | `/ftp`, `/support/logs`, `/metrics`, `/api-docs` exposés | Moyen | Restreindre ou supprimer les endpoints de debug ; authentification et autorisation ; inventaire des routes. | Plateforme / API | 2027-03-10 | Accès anonyme : 401/403 ; documentation et métriques réservées aux admins. |
| F18 | Quantité négative acceptée, commande de panier vide | Moyen | Validation métier côté serveur (quantité entière positive, panier non vide, total ≥ 0) et tests de régression. | Développement / Produit | 2027-03-10 | Quantité `-5` rejetée ; commande vide rejetée ; total toujours ≥ 0. |

## Suivi et indicateurs

- **Taux de correction** : constats corrigés / constats confirmés ouverts, par priorité.
- **Délai moyen de correction** : date de clôture − date de validation du constat.
- **Taux de régression** : constats rouverts après re-test.
- **Couverture des tests d'autorisation** : pourcentage d'endpoints critiques couverts par des tests automatisés A/B (BOLA/BFLA).

## Re-test

Chaque correction est vérifiée avec la requête et la réponse témoins du journal (`audit/journal_tests.md`). Un constat n'est clôturé qu'après re-test conforme et mise à jour de la preuve. Les constats F02, F10 et F11 sont réconciliés avant clôture ; F19 est retesté après correction du mécanisme de coupons.

