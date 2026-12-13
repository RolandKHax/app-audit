# Walkthrough pratique détaillé — audit web/API avec Caido et Burp Suite

**Projet** : Audit de sécurité des applications web et API avec Caido et Burp Suite

**Cibles du projet** : OWASP Juice Shop v20.5.0, `http://127.0.0.1:3000`, et OWASP crAPI, `http://127.0.0.1:8888`
**Type d'audit** : boîte grise, laboratoire local isolé

> **État du package** — les scripts d'automatisation concernent Juice Shop. Une campagne crAPI limitée a été documentée dans `audit/crapi/journal_crapi.md`, avec le constat CAPI-01. Maintenir deux jeux de résultats distincts; les étapes ci-dessous servent à reproduire ou compléter les contrôles restants.

## 1. Objectif et statut des tâches

La démonstration doit couvrir le cycle : cadrage, laboratoire, configuration des deux outils, cartographie, tests manuels, automatisation contrôlée, validation des preuves, qualification du risque et restitution.

Le package documente actuellement **16 constats confirmés, 2 partiels (F02, F11), 1 hypothèse non confirmée (F19) et 1 contrôle négatif (F20)**. Les tests GUI doivent vérifier et illustrer les observations ; ils ne transforment pas une hypothèse en fait sans preuve reproductible.

**À faire pour terminer la campagne engagée :**

- compléter l'autorisation, confirmer le périmètre et démarrer le lab ;
- configurer Caido et Burp, avec traces d'usage de chacun ;
- refaire les tests prioritaires, les tests A/B et les tentatives de confirmation F02/F11/F19 ;
- documenter les catégories non testées, intégrer les captures au rapport et au support.

**Compléments recommandés :** montrer Caido Automate ou Workflows, comparer les fonctions des deux outils et re-tester quelques constats après correction sur une copie isolée. Ne pas indiquer ces tâches comme réalisées tant qu'elles ne le sont pas.

## 2. Cadrage, autorisation et environnement

### 2.1 Autorisation et comptes

1. Compléter et faire signer `templates/autorisation_test.md` : auditeur, établissement, responsable, dates et signatures.
2. Confirmer que les cibles autorisées sont Juice Shop `127.0.0.1:3000` et crAPI `127.0.0.1:8888`. MailHog `127.0.0.1:8025` sert uniquement à recevoir les courriels de test. Ajouter d'autres ports au périmètre seulement s'ils sont nécessaires et explicitement autorisés.
3. Créer deux comptes contrôlés A et B, chacun dans son profil navigateur dédié.
4. Garder le compte de démonstration `jim@juice-sh.op` pour F12 : le test change son mot de passe.
5. Ne pas envoyer de requêtes SSRF vers un service OAST public ou un autre service tiers ; cela sort du périmètre local et demanderait une autorisation distincte.

### 2.2 Démarrer Juice Shop

Depuis `lab/` :

```bash
docker compose up -d
docker compose ps
```

Attendre que le conteneur soit `healthy`, puis vérifier `http://127.0.0.1:3000/` (réponse attendue : 200). Les consignes d'arrêt et de réinitialisation sont dans `lab/README.md`. Pour repartir d'un état neuf : `docker compose down` puis `docker compose up -d`. Cela efface les comptes et les changements stockés dans le conteneur.

Le compose du dépôt lie déjà l'application à la boucle locale. Ne pas exposer le lab sur le réseau.

### 2.3 Démarrer crAPI

Suivre le guide dédié [lab/crapi/README.md](../lab/crapi/README.md). Le dépôt officiel est téléchargé séparément dans `lab/crapi/crapi-src/` ; il ne remplace pas le Compose Juice Shop. Depuis `lab/crapi/` :

```bash
git clone https://github.com/OWASP/crAPI.git crapi-src
cd crapi-src/deploy/docker
git -C ../.. rev-parse HEAD
docker compose pull
LISTEN_IP=127.0.0.1 docker compose -f docker-compose.yml --compatibility up -d
docker compose ps
```

Vérifier l'interface `http://127.0.0.1:8888` et MailHog `http://127.0.0.1:8025`. Créer un compte avec une adresse de test, puis consulter MailHog pour le lien/code de validation. Avant de configurer le proxy, vérifier que les ports hôtes publiés sont liés à `127.0.0.1`. Le Compose upstream peut publier plusieurs ports (interface HTTP/TLS, MailHog et service chatbot) ; ajouter au Scope uniquement les interfaces nécessaires. Le chatbot et les appels à un fournisseur LLM ne sont pas requis.

Pour effacer l'état du laboratoire et ses volumes, depuis `lab/crapi/crapi-src/deploy/docker/` :

```bash
docker compose -f docker-compose.yml down -v
```

Cette commande supprime les données crAPI. Vérifier le répertoire courant avant de l'exécuter. `docker compose down` arrête les services sans effacer les volumes.

### 2.4 Journal et preuves

Les captures authentiques vont dans `captures/`. Les réponses brutes de `audit/evidence/` aident à comparer, mais ne remplacent pas les captures Burp/Caido.

Pour chaque test, noter date/heure, outil/version, cible, compte/rôle, identifiant du test, requête témoin, requête modifiée, statut, extrait pertinent, conclusion et nom de la capture. Masquer les jetons et données non nécessaires. La preuve doit montrer la réponse serveur, jamais une réponse modifiée dans le navigateur.

## 3. Configurer Caido et Burp

Les deux outils peuvent utiliser le port 8080 par défaut. Pour éviter le conflit, travaille en sessions successives ou attribue des ports distincts. Utilise un profil navigateur dédié par outil/session.

### 3.1 Caido

1. Lancer Caido sous le compte utilisateur courant, pas en administrateur/root.
2. Créer un projet `Juice Shop v20.5.0`, puis un projet séparé `crAPI`. Garder l'historique, les Findings, les comptes et les preuves distincts par cible.
3. Vérifier l'adresse et le port du proxy dans les réglages ; les valeurs peuvent dépendre de la version.
4. Si le Browser Launcher indique qu'aucun navigateur Chromium n'est installé, ce n'est pas une erreur de Caido. Utiliser Firefox dans un profil dédié et le configurer manuellement : Paramètres → chercher `proxy` → Configurer le proxy → Configuration manuelle ; HTTP proxy `127.0.0.1`, port `8080`. Enlever `127.0.0.1` et `localhost` de la liste `No proxy for` s'ils y figurent, sinon Firefox peut contourner Caido pour la cible locale. Ne pas cocher le proxy HTTPS pour cette campagne HTTP.
5. Dans Scopes, créer un preset par projet (par exemple `JuiceShop-local` avec `127.0.0.1` et `crAPI-local` avec `127.0.0.1`), puis l'activer. **Attention : Caido Scope filtre par hôte/IP, pas par port.** La règle `127.0.0.1` couvre donc plusieurs services locaux ; le preset ne bloque pas techniquement les autres ports. Dans chaque projet, naviguer uniquement vers le port prévu (3000 ou 8888), vérifier le port de destination dans History et ne pas automatiser le trafic vers les autres services. Utiliser MailHog sur 8025 uniquement pour lire les courriels de validation.
6. Garder Intercept désactivé pour la navigation ordinaire ; l'activer uniquement pour une démonstration ponctuelle.
7. Visiter `http://127.0.0.1:3000`, puis `http://127.0.0.1:8888` dans une campagne séparée ; vérifier History et Sitemap pour chaque cible.
8. Repérer Replay, Automate, Workflows et Findings.

Pour une navigation web proxifiée, la configuration manuelle de Firefox est une solution de repli prise en charge. Le navigateur préconfiguré Caido n'est disponible que si un navigateur Chromium est installé.

Ce lab utilise HTTP : le certificat CA n'est pas nécessaire pour Juice Shop. Pour une cible HTTPS explicitement autorisée, importer la CA uniquement dans le navigateur de test.

**Captures** : projet/cible, proxy local, Scope activé, première requête dans History et Sitemap.

### 3.2 Burp Suite Community

1. Lancer Burp et choisir `Temporary project`.
2. Vérifier Proxy Listener et le lier à `127.0.0.1`. Choisir un port différent de Caido si les deux tournent simultanément.
3. Utiliser le navigateur intégré de Burp ou un profil dédié configuré vers ce listener.
4. Dans Target → Scope, ajouter les URLs autorisées et, si l'interface le permet, préciser les ports : `http://127.0.0.1:3000` et `http://127.0.0.1:8888`. Inclure `http://127.0.0.1:8025` uniquement pour valider les courriels de test. Ne pas inclure les interfaces TLS/MCP ou autres ports publiés par crAPI sans nécessité et autorisation explicite.
5. Garder Intercept désactivé pour la cartographie.
6. Visiter Juice Shop et vérifier Proxy → HTTP history et Target → Site map.

Le certificat CA n'est pas requis pour ce lab HTTP. Pour HTTPS autorisé, l'importer uniquement dans le profil de test. Dans Community, utiliser Proxy, Repeater et Decoder pour les tests manuels. Ne pas revendiquer Scanner, Collaborator ou sauvegarde de projet Professional si ces fonctions n'étaient pas disponibles ; limiter Intruder à de petites séries contrôlées.

**Captures** : listener local, Scope, HTTP history et Site map.

### 3.3 Montrer l'usage des deux outils

Le sujet porte sur Caido et Burp : le walkthrough ne les présente donc pas comme interchangeables. La campagne peut répartir les tâches ainsi :

| Activité | Outil principal | Preuve |
|---|---|---|
| Cartographie | Caido | History, Sitemap, Scope |
| Rejeu F01 | Burp | Repeater, témoin et réponse |
| JWT F03 | Burp Decoder ou Caido | jeton inspecté et requête |
| Tests A/B F05–F06 | l'un, puis rejeu représentatif dans l'autre | deux sessions isolées, accès/effet vérifié |
| Automatisation | Caido Automate/Workflow si disponible | petite série ou finding dédupliqué |
| Traçabilité | Caido Findings et journal du projet | constat lié à une preuve |

Ajouter au rapport une table activité / outil / fonction / résultat / limite. Si une fonction manque dans l'édition installée, le noter et réaliser le test manuellement dans l'autre outil.

## 4. Cartographier Juice Shop

Avec Intercept désactivé, parcourir accueil, catalogue, recherche, inscription, connexion, panier, profil, feedback/commentaires et réinitialisation. Répéter les parcours authentifiés avec A puis B dans des profils distincts. Relever les méthodes, chemins, paramètres, authentification, rôle testé et observation.

| Surface | Chemins à repérer | Constats |
|---|---|---|
| Connexion/inscription | `POST /rest/user/login`, `POST /api/Users` | F01, F07–F09, F12 |
| Recherche | `GET /rest/products/search?q=...` | F02, F16 |
| Utilisateurs | `GET /api/Users/`, `GET /api/Users/:id` | F03, F05, F13 |
| Paniers | `GET /rest/basket/:id`, `GET/PUT /api/BasketItems/:id` | F05, F06, F18 |
| Profil | `POST /profile/image/url` | F11 |
| Mot de passe | `GET /rest/user/security-question`, `POST /rest/user/reset-password` | F12, F13 |
| Upload | `POST /file-upload` | F10 |
| Coupon | `PUT /rest/basket/:id/coupon/:code` | F19 |
| Feedback | `/api/Feedbacks/` | F20, tests XSS complémentaires |
| Routes publiques | `/ftp/`, `/support/logs`, `/metrics`, `/api-docs` | F17 |
| Configuration | `/`, `/api/Products/` | F14, F15 |

Compléter l'inventaire avec les routes réellement vues dans les deux site maps. Ne pas inventer d'endpoints. Comparer les routes observées avec `/api-docs`. Les catégories absentes des résultats — par exemple CSRF, NoSQL, injection de commande, cryptographie ou journalisation — doivent être notées « non testées » ou « hors périmètre », et non laissées implicitement comme couvertes.

**Captures** : Sitemap Caido, Site map Burp et tableau d'inventaire.

## 5. Méthode de test commune

Pour chaque constat :

1. vérifier Scope et disponibilité du lab ;
2. envoyer une requête témoin ;
3. envoyer une seule variante à la fois depuis Replay/Repeater ;
4. comparer statut, contenu et en-têtes ; une différence de taille seule ne suffit pas ;
5. vérifier côté serveur l'effet réel, particulièrement pour les tests A/B et logique métier ;
6. capturer requête et réponse et consigner l'interprétation ;
7. classer confirmé, partiel, non confirmé, contrôle négatif ou non testé.

Si la GUI diverge des preuves Python, conserver le résultat du rejeu et vérifier version, état du conteneur, compte et session avant de changer le constat.

## 6. Tests détaillés — constats F01 à F20

### F01 — SQLi d'authentification (critique, 9.8)

Rejouer `POST /rest/user/login`. Témoin : `{"email":"auditeur.a.f13310@example.com","password":"mauvais"}` → 401 attendu. Test : `{"email":"' OR 1=1--","password":"x"}` → preuve antérieure : 200 et jeton associé à `admin@juice-sh.op`. Capturer corps, statut et jeton décodé ; masquer la partie inutile du jeton.

### F02 — SQLi recherche (partiel, score potentiel)

Sur `GET /rest/products/search?q=`, rejouer séparément `apple' AND 1=1--` et `apple' AND 1=2--`, puis comparer avec les tentatives UNION archivées dans `audit/evidence/R2_05_sqli_union_recherche.txt` et `R3_02_sqli_union_users.txt`. Les erreurs SQLite 500 démontrent une erreur, pas une extraction. Si tu poursuis, établir une requête compatible dans le lab et chercher une preuve minimale. Sans donnée contrôlée renvoyée, maintenir le statut partiel.

### F03 — JWT alg=none (élevé, 8.2)

Dans Decoder, inspecter/construire le jeton correspondant à la preuve du dépôt, puis envoyer `GET /api/Users` avec `Authorization: Bearer <jeton>`. Capturer l'en-tête/payload décodé, la requête et la réponse 200 attendue. Limiter les données de réponse affichées.

### F04 — jeton réutilisable après logout (moyen, 5.4)

Se connecter avec A et conserver localement son jeton. Vérifier avant déconnexion qu'il permet `GET /rest/user/whoami` ou `GET /rest/basket/:idA` (200). Puis cliquer sur **Logout** dans l'interface Juice Shop. Cette version peut effectuer la déconnexion côté navigateur en supprimant le jeton sans envoyer de requête serveur `POST /rest/user/logout` ; l'absence de cette requête dans HTTP history est donc attendue. Sans se reconnecter, rejouer dans Repeater l'appel protégé en présentant explicitement l'ancien jeton dans `Authorization: Bearer <ancien_jeton>` (sans cookie). Si le serveur répond encore 200 avec l'identité/le panier de A, la session n'a pas été révoquée. Capturer l'appel avant logout, l'action Logout (ou l'absence d'appel réseau) et le rejeu après logout. Ne pas fabriquer une requête de logout vers un endpoint qui n'apparaît pas dans le trafic réel.

### F05 — BOLA/BFLA en lecture (moyen, 6.5)

Avec deux sessions distinctes, identifier panier et item de B. Avec le jeton de A, demander `GET /rest/basket/:idB`, `GET /api/BasketItems/:idB`, `GET /api/Users/:idB` et `GET /api/Users/`. Vérifier l'identité de l'objet avec B. Capturer les échanges et remplir la matrice A/B de la section 9. Utiliser les IDs réellement créés, pas des valeurs d'une ancienne session.

### F06 — écriture sur l'item d'un tiers (moyen, 4.3)

Relever la quantité d'un item de B. Envoyer avec le jeton A `PUT /api/BasketItems/:idB` et `{"quantity":5}`. Relire avec B et montrer que la valeur a changé. Le 200 seul ne prouve pas l'impact. Réinitialiser l'état après le scénario.

### F07 — rôle admin à l'inscription (moyen, 6.5)

Sur `POST /api/Users`, utiliser un nouvel e-mail de test et ajouter `"role":"admin"`. Vérifier le rôle retourné et, si possible, confirmer dans le lab l'accès obtenu. Compte jetable ; réinitialiser ensuite.

### F08 — mot de passe faible accepté (moyen, 6.5)

Créer un compte neuf avec le mot de passe faible documenté (`"1"`). Capturer requête et réponse ; ne jamais réutiliser ce mot de passe hors du lab.

### F09 — limitation des tentatives (moyen, 6.5)

Faire une série courte et contrôlée de 15 connexions erronées sur un compte de test, avec un délai raisonnable. Observer 401, 429, blocage ou ralentissement. Les preuves existantes montrent 15 réponses 401 sans 429. Ne pas augmenter la cadence et ne pas faire de test de charge.

### F10 — XXE à l'upload (moyen, 6.5)

Rejouer le multipart de `POST /file-upload` avec le fichier de test archivé. Exemple de contenu :

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<root>&xxe;</root>
```

Capturer multipart et réponse avec l'extrait minimal montrant le marqueur déjà observé. Si le rejeu ne reproduit pas le résultat, noter la divergence.

### F11 — SSRF potentielle (partiel, 5.4 potentiel)

Le service Juice Shop tourne dans un conteneur. Un listener sur l'hôte lié à `127.0.0.1` ne sera pas joignable comme `127.0.0.1` depuis ce conteneur. Pour un callback contrôlé, lancer le listener dans un conteneur attaché au même réseau Docker que Juice Shop, sans publier de port hôte ; relever le nom du réseau via `docker network ls`/`docker inspect juice-shop-audit` et consulter le listener avec `docker logs`.

Avec une session de test, rejouer `POST /profile/image/url` en ciblant le nom du conteneur listener et le port 4444 sur ce réseau. Vérifier la réponse et le journal du listener, puis capturer les deux. Les preuves antérieures n'ont pas établi de callback fiable : garder F11 partiel si le nouveau test ne confirme pas l'impact. Pas d'OAST public sans autorisation distincte.

### F12 — reset de mot de passe (critique, 9.1)

Le test change l'état du compte ; commencer sur un lab réinitialisé. Demander `GET /rest/user/security-question?email=jim@juice-sh.op`, puis rejouer le POST reset avec les valeurs de test consignées dans les preuves (réponse `Samuel`, nouveau mot de passe jetable). Vérifier la réponse et, si nécessaire, la connexion dans le lab. Capturer question, requête et réponse sans exposer de données inutiles ; réinitialiser le conteneur après.

### F13 — question de sécurité divulguée (moyen, 5.3)

Sans authentification, demander `GET /rest/user/security-question?email=admin@juice-sh.op`. Capturer le statut et le champ divulgué. Une comparaison avec une adresse inconnue peut montrer l'énumération si elle reste dans le périmètre.

### F14 — CORS (moyen, 5.3)

Sur `GET /api/Products/` ajouter `Origin: https://evil.example`. Inspecter `Access-Control-Allow-Origin` et `Access-Control-Allow-Credentials`. Capturer les en-têtes ; ne pas déduire l'exposition de données authentifiées du seul wildcard sans examiner les credentials et le contexte.

### F15 — en-têtes de sécurité (moyen, 5.3)

Comparer `/` et `/api/Products/`. Relever CSP, HSTS, Referrer-Policy, COOP/CORP, X-Content-Type-Options, X-Frame-Options et Permissions-Policy. Capturer les en-têtes. Le lab local en HTTP ne permet pas de conclure sur le HSTS d'un éventuel déploiement HTTPS.

### F16 — erreurs détaillées (moyen, 5.3)

Rejouer les trois cas archivés : recherche malformée, `GET /api/Orders/` et JSON malformé au login. Capturer statut et détail interne pertinent (erreur SQLite, chemin ou type d'exception), sans recopier toute trace inutile.

### F17 — routes publiques (moyen, 5.3)

Sans authentification, visiter `/ftp/`, `/support/logs`, `/metrics` et `/api-docs`. Noter statut, type de contenu et information exposée. Capturer les extraits pertinents et distinguer documentation publique de donnée sensible.

### F18 — logique métier (moyen, 4.3)

Sur un panier jetable, tester la quantité négative puis une commande avec panier vide. Vérifier la réponse et l'état effectif du panier/commande. Capturer et réinitialiser le lab après.

### F19 — coupon prévisible (hypothèse)

Sur panier neuf, essayer le code du dossier `DEC26-10` : `l}6D#hz3Tq`, encodé dans le chemin URL comme `l%7D6D%23hz3Tq`. Vérifier statut et remise réellement appliquée, puis comparer à un code aléatoire. Les essais antérieurs n'ont pas confirmé F19. Une réponse ambiguë ne confirme pas le constat ; ne mettre à jour les documents qu'avec une preuve reproductible.

### F20 — contrôles négatifs

Rejouer `TRACE /` et vérifier si les en-têtes sont réfléchis. Rejouer le vecteur de commentaire XSS archivé et vérifier la valeur enregistrée puis restituée. Capturer les deux réponses. Un vecteur neutralisé ne prouve pas l'absence de XSS sur les autres champs/contexte.

## 7. Couverture complémentaire à déclarer

Le tableau évite de laisser croire que F01–F20 couvrent toutes les catégories du guide général.

| Domaine | Couverture existante | Décision à documenter |
|---|---|---|
| BOLA/BFLA et mass assignment | F05–F07 | compléter matrice A/B et preuve d'appartenance |
| Authentification/session | F01, F04, F08, F09, F12, F13 | préciser si cookies, expiration et invalidation ont été examinés |
| XSS | F20 est un contrôle négatif limité | tester d'autres champs identifiés en navigation, ou noter non testé |
| CSRF | aucun constat documenté | analyser actions d'état et protections, ou noter non testé |
| NoSQL, commande, SSTI | aucun constat documenté | ne tester que si un point d'entrée pertinent existe ; sinon non testé |
| SSRF | F11 partiel | listener local ; aucun service externe sans nouvelle autorisation |
| Upload | F10 couvre XXE | ne pas généraliser à taille, MIME, stockage et exécution |
| CORS/config/exposition | F14–F17 | compléter avec observations réelles ; contexte HTTP local à préciser |
| Cryptographie/TLS | non couvert | hors de ce lab HTTP sauf cible HTTPS explicitement autorisée |
| Ressources | petit échantillon F09 | aucun test de charge ; série courte uniquement |
| Journaux/alertes | non couvert | préciser l'absence d'accès aux systèmes de logs si applicable |
| Inventaire API | routes Juice Shop et premiers endpoints crAPI consignés | compléter avec OpenAPI/History et maintenir un inventaire distinct |

## 8. Campagne crAPI — API et microservices

La section décrit comment reproduire et compléter la campagne crAPI. CAPI-01 est déjà consigné comme BOLA dans `audit/crapi/findings/`; les autres résultats restent dans le journal tant qu'ils ne constituent pas un défaut confirmé. Ne jamais agréger les constats crAPI aux décomptes F01–F20 de Juice Shop.

### 8.1 Parcours fonctionnel et cartographie

1. Avec le proxy configuré, ouvrir `http://127.0.0.1:8888` et laisser Intercept désactivé.
2. Créer deux comptes de test, A et B. Utiliser MailHog sur `http://127.0.0.1:8025` pour les courriels de validation ; ne pas utiliser de vraies adresses ou données personnelles.
3. Suivre le parcours normal : inscription, connexion, profil, ajout/consultation d'un véhicule, interaction avec les mécaniciens, communauté et commandes si disponibles.
4. Dans Caido, relever History et Sitemap ; dans Burp, relever HTTP history et Site map. Capturer une activité représentative avec chacun des outils.
5. Repérer la spécification OpenAPI/Swagger proposée par l'application. Le dépôt source officiel contient aussi `openapi-spec/crapi-openapi-spec.json` ; l'importer dans un outil seulement si cette fonction est disponible.
6. Réconcilier documentation et trafic réellement observé. Construire un inventaire : opération, méthode, chemin, paramètres, authentification attendue, compte/rôle utilisé, résultat et preuve.

### 8.2 Tests API ciblés, contrôlés et non destructifs

Pour chaque test, capturer une requête normale témoin, puis modifier un seul identifiant/champ. Utiliser les comptes A et B, arrêter dès que l'impact minimal est démontré et ne pas supprimer les données d'autres comptes.

| Risque API | Démarche dans Replay/Repeater | Preuve nécessaire |
|---|---|---|
| Authentification / JWT | Comparer requête sans jeton, jeton A valide et jeton expiré/invalide sur une ressource personnelle. Inspecter les claims et la validation serveur. | Statuts/réponses comparés, sans exposer le jeton complet |
| BOLA — véhicule | Depuis A, suivre les IDs et références accessibles à A, puis vérifier si un objet explicitement attribué à B est retourné à A. Les identifiants ne sont pas nécessairement séquentiels. | Ressource de B identifiée et réponse obtenue par A, avec confirmation via B |
| BOLA — rapport de mécanicien | Créer une demande de service de test, suivre le lien/identifiant du rapport retourné, puis vérifier l'autorisation avec l'autre session. | A accède ou se voit refuser un rapport créé par B |
| BFLA | À partir des opérations découvertes dans OpenAPI/traffic, appeler une fonction réservée à un rôle différent avec A. Éviter les opérations de suppression. | Fonction et rôle du compte montrés, réponse observée |
| Mass assignment / propriétés | Sur un objet contrôlé par A, ajouter un champ non présent dans le formulaire (par ex. propriété de rôle/propriété interne uniquement si le schéma et le flux la suggèrent). Vérifier la valeur persistée par une lecture de contrôle. | Requête, réponse, puis valeur relue ; champ accepté ≠ impact à lui seul |
| Exposition excessive | Examiner les réponses de profil, véhicule, vidéo et communauté ; comparer champs renvoyés avec ceux utiles à la fonction. | Champ réellement sensible/interne et contexte d'accès |
| Limitation de débit | Faire uniquement une courte série de connexions erronées sur un compte de test, avec délai ; ne pas exécuter le défi de DoS. | Statuts et comportement de limitation, nombre/cadence consignés |
| SSRF | Facultatif. Ne tester qu'avec un listener isolé sur le réseau Docker crAPI, sans port publié sur l'hôte. `127.0.0.1` dans un conteneur désigne ce conteneur ; un listener de l'hôte n'y sera pas automatiquement accessible. | Callback reçu par le listener du réseau Docker et requête Replay/Repeater |
| Injection | Examiner paramètres de recherche/coupon et erreurs dans les opérations repérées. Garder les tests non destructifs et confirmer l'effet au-delà d'une erreur. | Témoin, variante, preuve d'impact contrôlée |

**À exclure de cette campagne** : le défi crAPI de déni de service (DoS), le fuzzing de masse, l'extraction massive de données, toute cible externe SSRF et les intégrations LLM/chatbot. Un listener SSRF n'est pas requis pour les trois tests minimum proposés. Les exemples officiels de défis servent à orienter la couverture, pas à justifier des actions destructrices.

### 8.3 Résultats et Findings crAPI

Mettre à jour `audit/crapi/journal_crapi.md` pour chaque essai et lier les preuves expurgées. La fiche confirmée CAPI-01 se trouve dans `audit/crapi/findings/`. Dans Caido Findings, créer des findings vérifiés et les dédupliquer par cause. Dans Burp Community, consigner manuellement les résultats. Chaque finding contient titre, risque, composant, description, impact, étapes, preuve, recommandation, références, date, outil/version et statut. Anonymiser les utilisateurs A/B.

Si un résultat ne se reproduit pas, le classer partiel/non confirmé. Une réponse HTTP 200, un challenge résolu ou un comportement surprenant n'est pas en soi une preuve suffisante sans propriété/impact métier établi.

### 8.4 Livrables minimum pour la seconde cible

- capture du Scope et du Sitemap crAPI dans Caido et Burp ;
- inventaire d'opérations (OpenAPI + trafic) ;
- deux comptes de test et matrice d'autorisation A/B ;
- au moins trois tests ciblés de catégories distinctes (par exemple BOLA, authentification/JWT et mass assignment/exposition) avec témoins et preuves ;
- journal et fiches crAPI séparés des constats Juice Shop ;
- synthèse des catégories non testées, des opérations non destructives exclues et des limites.

## 9. Automatisation légère avec Caido

L'objectif est d'illustrer l'automatisation, pas de générer un volume élevé.

### 9.1 Automate

1. Préparer une requête de login avec un compte de test jetable.
2. L'envoyer vers Automate et remplacer uniquement le mot de passe par 10–20 valeurs de test non sensibles.
3. Choisir une stratégie séquentielle et un délai raisonnable.
4. Lancer la série, trier par statut et observer si le comportement de limitation F09 change.
5. Arrêter en cas de blocage ou de comportement inattendu.
6. Capturer la configuration et un résumé. Ne pas transformer l'exercice en attaque par dictionnaire ou test de charge.

Si Automate n'est pas disponible dans l'édition utilisée, documenter la limite et effectuer une petite comparaison manuelle dans Replay/Repeater.

### 9.2 Workflow passif d'en-têtes (si disponible)

Créer un workflow sur les réponses in-scope : déclenchement à la réponse, vérification de quelques en-têtes (CSP, HSTS, Referrer-Policy, X-Content-Type-Options), finding/annotation si absent, déduplication par hôte et en-tête. Vérifier chaque résultat manuellement dans la réponse brute avant de le qualifier. Capturer le workflow, une réponse et le finding.

### 9.3 Comparer les outils

Dans le rapport, comparer les activités réellement faites : Caido History/Sitemap/Replay/Automate/Workflows/Findings et Burp Proxy/Site map/Repeater/Decoder/Intruder Community. Indiquer facilité, résultat et limite rencontrée. Ne pas annoncer de scanner si aucun scanner n'a été exécuté.

## 10. Matrices d'autorisation A/B

Remplir avec les IDs et statuts réellement observés, et non ceux d'une ancienne session.

| Requête | A sur son objet | A sur objet B | B sur son objet | Admin si testé | Preuve |
|---|---:|---:|---:|---:|---|
| `GET /rest/basket/:id` |  |  |  |  |  |
| `GET /api/BasketItems/:id` |  |  |  |  |  |
| `PUT /api/BasketItems/:id` |  |  |  |  |  |
| `GET /api/Users/` |  |  |  |  |  |
| `GET /api/Users/:id` |  |  |  |  |  |

Pour chaque cellule, noter le code HTTP et l'effet (ex. objet de B renvoyé, quantité modifiée, refus). Masquer les jetons dans les captures remises.

Pour crAPI, utiliser une matrice séparée afin de ne pas mélanger les identifiants ni les comptes avec Juice Shop :

| Opération/objet crAPI | A sur sa ressource | A sur ressource B | B sur sa ressource | Preuve |
|---|---:|---:|---:|---|
| Profil |  |  |  |  |
| Véhicule / localisation |  |  |  |  |
| Rapport mécanicien |  |  |  |  |
| Opération administrative en lecture seule |  |  |  |  |

Ne tester les suppressions proposées par certains défis qu'avec un objet jetable créé par l'auditeur et uniquement si l'autorisation couvre la modification d'état. Le minimum demandé pour ce walkthrough peut être démontré par des lectures/contrôles non destructifs.

## 11. Captures à produire

Déposer des captures PNG authentiques dans `captures/`, avec requête, statut et réponse pertinents visibles. Captures prioritaires :

- `capture_config_caido_scope.png`, `capture_config_burp_scope.png` ;
- `capture_sitemap_caido.png`, `capture_sitemap_burp.png` ;
- `capture_F01_login_sqli.png`, `capture_F03_jwt_none.png` ;
- `capture_F05_bola_bfa.png`, `capture_F06_bola_ecriture.png` ;
- `capture_F10_xxe.png`, `capture_F12_reset_jim.png` ;
- `capture_F02_recherche.png`, `capture_F11_listener.png`, `capture_F19_coupon.png` même si le résultat reste partiel/négatif ;
- `capture_F20_controles_negatifs.png` ;
- `capture_caido_automate.png` et/ou `capture_caido_workflow.png` si faits.
- `capture_crapi_scope_caido.png`, `capture_crapi_scope_burp.png` et un inventaire OpenAPI/History ;
- captures des trois tests crAPI retenus, avec témoin, compte, réponse et résultat A/B.

Produire aussi une capture lisible pour les constats F04, F07–F09 et F13–F18. Une capture peut couvrir plusieurs échanges si les étapes restent claires. Ne pas retoucher les réponses pour simuler un résultat ; noter outil, date, version et identifiant du test dans le journal.

## 12. Validation et clôture

1. Comparer les résultats GUI aux preuves existantes. En cas de changement de statut, mettre à jour fiche, index, journal, métadonnées, rapport et plan de remédiation ensemble.
2. Si le code et le temps sont disponibles, corriger au moins deux constats sur une copie isolée puis rejouer les mêmes requêtes. Le dépôt actuel ne contient pas le code source Juice Shop : décrire ce re-test comme une extension distincte s'il est entrepris.
3. Intégrer les captures, l'inventaire d'endpoints, la matrice A/B et la comparaison Caido/Burp au rapport et au support.
4. Indiquer les catégories non testées, les fonctions indisponibles et l'absence éventuelle de re-test. L'état actuel de la campagne figure dans `audit/crapi/journal_crapi.md`.
5. Vérifier noms, dates, versions, anonymisation et cohérence des décomptes.
6. Régénérer les PDF si les sources ont changé : `python3 audit/scripts/build_docs.py`.
7. Répéter la soutenance avec une démo de 3–5 minutes et garder les preuves brutes comme solution de secours.
8. Préparer le package final en excluant caches, dépendances locales et `.git`.

## 13. Checklist de fin

- [ ] Autorisation complétée/signée et cible strictement locale.
- [ ] Juice Shop démarré, vérifié et réinitialisable.
- [ ] crAPI démarrée sur localhost, MailHog limité à la validation des comptes de test.
- [ ] Deux comptes et profils A/B isolés.
- [ ] Caido et Burp configurés, Scope local activé, captures de configuration prises.
- [ ] Usage des deux outils démontré.
- [ ] Cartographie et inventaire d'endpoints conservés.
- [ ] Cartographie crAPI/OpenAPI et tests API documentés séparément.
- [ ] Tests prioritaires rejoués avec témoin, résultat et capture.
- [ ] Matrice A/B remplie avec observations réelles.
- [ ] F02/F11/F19 retestés ou statut non confirmé maintenu.
- [ ] Automate/Workflow montré ou indisponibilité documentée.
- [ ] Catégories non couvertes et limites de chaque cible déclarées.
- [ ] Journal, rapport, support et PDF mis à jour.
- [ ] Démo répétée, plan de secours prêt, package final vérifié.

**Règle de conclusion** : rapporter ce qui a été observé pendant cette campagne. Les preuves Python et résultats attendus guident le rejeu, mais ne doivent pas être présentés comme des captures ou observations GUI nouvellement obtenues.
