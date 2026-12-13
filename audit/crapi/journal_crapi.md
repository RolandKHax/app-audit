# Journal de tests — crAPI

> Journal de la campagne crAPI. Ces résultats restent séparés des constats F01–F20 de Juice Shop. Les captures originales qui contiennent des secrets ou des données personnelles sont exclues des publications.

**Cible prévue** : OWASP crAPI, `http://127.0.0.1:8888`  
**MailHog** : `http://127.0.0.1:8025`, uniquement pour les comptes de test  
**Périmètre** : localhost ; autres ports interdits sauf ajout explicite à l'autorisation  
**Version/commit crAPI** : à relever avant la remise
**Outils/versions** : Caido (version à relever); Burp utilisé pour la campagne Juice Shop, interaction crAPI Burp à ajouter si exigée par le barème
**Date de campagne** : essais observés le 13 décembre 2026 ; couverture partielle

## Comptes de test

| Alias | E-mail synthétique | Rôle | Créé le | Notes |
|---|---|---|---|---|
| A |  | utilisateur |  |  |
| B |  | utilisateur |  |  |

Ne pas inscrire les mots de passe ou jetons complets dans le journal.

## Inventaire des opérations

| ID | Méthode | Chemin | Auth requise | Paramètres/objet | Compte utilisé | Source (OpenAPI/traffic) | Notes |
|---|---|---|---|---|---|---|---|
| OP-01 | POST | `/identity/api/auth/verify` | Jeton fourni dans le JSON pour validation | `token` | Compte de test A | Trafic Caido | Réponse compare un jeton valide, altéré et vide |
| OP-02 | GET | `/identity/api/v2/vehicle/{carId}/location` | Bearer | `carId` | Comptes de test A et B | Trafic Caido | Comparaison A/B réalisée sur le même véhicule : le jeton A permet de lire la localisation et les données de B |

## Résultats de tests

Statuts autorisés : **à faire**, **confirmé**, **partiel**, **non confirmé**, **contrôle négatif**, **non testé**.

| ID | Catégorie | Hypothèse / objectif | Témoin et compte | Variante envoyée | Réponse observée | Impact vérifié | Outil/version/date | Preuve | Statut |
|---|---|---|---|---|---|---|---|---|---|
| API-C-01 | BOLA | Vérifier l'accès A à une ressource appartenant à B | B lit son véhicule : `200` ; A tente le même `carId` avec son propre Bearer | `GET /identity/api/v2/vehicle/{carId}/location`, même UUID sous les deux comptes | B obtient `200`; A obtient aussi `200` avec le même `carId`, les mêmes coordonnées et les mêmes nom/e-mail | Lecture intercompte non autorisée de la localisation et des données associées du propriétaire B | Caido, 2026-12-13 (version à noter) | `capture_crapi_vehicle_location_B_own_car_200_A_MASQUER.png`; `capture_crapi_vehicle_location_A_reads_B_car_200_A_MASQUER.png` | confirmé* |
| API-C-02 | Auth/JWT | Vérifier que l'endpoint de validation distingue un JWT valide d'un jeton altéré ou vide | Valide : A ; témoin négatif : jeton altéré | `POST /identity/api/auth/verify` avec jeton valide puis altéré | Valide `200` (« valid JWT token »), altéré `401` (« not a valid JWT token ») | Aucun bypass observé sur cet endpoint ; contrôle de validité du jeton cohérent | Caido, 2026-12-13 (version à noter) | Captures `capture_crapi_auth_verify_valid_200_A_MASQUER.png`, `capture_crapi_auth_verify_modified_401_A_MASQUER.png` | contrôle négatif |
| API-C-03 | Contrôle d'accès / validation OTP | Vérifier le changement de numéro avec le compte propriétaire, sans jeton, et avec un numéro non associé | Témoin de changement : `200`; sans Bearer : `401`; variante refusée : `403` (« number parameter doesn't belong to the user ») | `POST /identity/api/v2/user/verify-phone-otp`; la variante avec `old_email`/`new_email` est invalide pour cette route et retourne `400` | Contrôle d'accès intercompte non concluant : captures ne relient pas les jetons et propriétaires; validation OTP réussie sur un compte | Caido, 2026-12-13 (version à relever) | Captures privées `capture_crapi_phone_change_*_A_MASQUER.png` (non publiées) | partiel |
| API-C-04 | Exposition / mass assignment | Vérifier les propriétés retournées ou acceptées sur un objet de test |  |  |  |  |  |  | à faire |
| API-C-05 | Rate limiting contrôlé | Petite série de tentatives sur un compte jetable |  |  |  |  |  |  | à faire |
| API-C-06 | SSRF locale (si route adaptée) | Facultatif : vérifier un callback vers un listener sur le réseau Docker crAPI, sans port publié |  |  |  |  |  |  | à faire |

**Variante auxiliaire API-C-02** : le jeton vide a retourné `400` avec une erreur Bean Validation (`NotBlank`). La capture affiche `Content-Length: 472` alors que le corps visible est court ; ne pas retenir ce résultat comme preuve finale avant de vérifier que Caido recalcule la longueur du corps lors du rejeu. Cette variante n'est pas nécessaire au constat du test : le couple valide `200` / modifié `401` est déjà documenté.

**API-C-03 — limite d'interprétation** : la capture du changement autorisé renvoie `200`, l'absence de Bearer renvoie `401`, et une variante renvoie `403` avec un message de propriété du numéro. Ces échanges sont des indices d'un contrôle d'accès, mais l'association du jeton de la requête refusée avec un compte distinct du propriétaire du numéro n'est pas établie dans les captures. Ne pas déclarer une vulnérabilité ni une protection intercompte définitivement validée avant d'ajouter un témoin A/B explicite. La capture avec `old_email`/`new_email` envoyée à la route téléphone est une requête mal formée et n'étaye pas le test.

Ne pas lancer le défi DoS, de rafales massives, d'extraction massive, de suppression de données tierces, de fournisseur LLM ou d'appel vers une cible SSRF externe. Un listener lié à `127.0.0.1` sur l'hôte n'est pas automatiquement joignable depuis un conteneur ; tout listener doit être isolé sur le réseau Docker concerné et ne publier aucun port hôte.

## Matrice A/B

| Ressource/opération | A sur sa ressource | A sur ressource B | B sur sa ressource | Preuve/observation |
|---|---|---|---|---|
| Profil |  |  |  |  |
| Véhicule/localisation | `200` sur le véhicule de A (à capturer pour compléter le témoin A) | `200` sur le véhicule de B; même réponse métier exposée | `200` sur son véhicule | Captures B propriétaire et A lecteur; UUID identique |
| Changement de téléphone | `200` observé, compte à confirmer | `403` observé, appartenance des comptes à confirmer | `200` observé, compte à confirmer | Captures candidat; manque la preuve sûre du lien compte/numéro |
| Rapport de mécanicien |  |  |  |  |

## Fiche de constat

Pour chaque résultat confirmé, créer une fiche séparée dans `audit/crapi/findings/` avec : identifiant `CAPI-nn`, titre, sévérité et justification, catégorie OWASP API Top 10, endpoint, description, impact métier, préconditions, étapes, requête/réponse minimales, capture, recommandation, limites et statut. Anonymiser les comptes A/B et masquer les secrets.

*Le statut API-C-01 repose sur la déclaration de l'auditeur que la première capture utilise le jeton du propriétaire B et la seconde celui de A. Avant diffusion du rapport, vérifier que les deux jetons correspondent bien à deux comptes distincts (sans publier les jetons) et anonymiser l'identité, l'e-mail et les coordonnées affichés.*


