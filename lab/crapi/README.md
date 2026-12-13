# Second laboratoire : OWASP crAPI

## Objectif

crAPI est le second laboratoire du projet. Il complète Juice Shop par une application centrée sur les API et plusieurs services. Les résultats crAPI doivent avoir leurs propres notes, preuves et constats ; ils ne changent pas les statuts F01–F20, qui concernent Juice Shop.

## Périmètre local

- Application/API : `http://127.0.0.1:8888`
- Interface de courrier de test MailHog : `http://127.0.0.1:8025`
- Déploiement : dépôt officiel OWASP crAPI, `deploy/docker`.
- Ne pas utiliser `LISTEN_IP=0.0.0.0`. Les ports publiés doivent rester sur `127.0.0.1`.
- Ne pas tester d'autres cibles, services ou domaines externes. Le chatbot et toute intégration de modèle externe ne sont pas nécessaires pour ce projet.

La configuration officielle expose d'autres ports optionnels pour TLS/MCP. Ils doivent eux aussi rester liés à localhost. N'ajoute ces endpoints au Scope que si tu les utilises et que l'autorisation les couvre.

## Installation et démarrage

Prérequis : Docker Engine/Desktop et Docker Compose v2. Depuis le dossier `lab/crapi/` :

```bash
git clone https://github.com/OWASP/crAPI.git crapi-src
cd crapi-src/deploy/docker
git -C ../.. rev-parse HEAD
docker compose pull
LISTEN_IP=127.0.0.1 docker compose -f docker-compose.yml --compatibility up -d
docker compose ps
```

La procédure suit le guide officiel crAPI. La variable `LISTEN_IP` est forcée à localhost lors du démarrage pour éviter une publication réseau. Vérifier `http://127.0.0.1:8888` et l'interface MailHog `http://127.0.0.1:8025`. Le premier démarrage peut prendre plusieurs minutes ; suivre l'état avec `docker compose ps` et `docker compose logs -f`.

Pour le courrier de validation : créer un compte de test via l'application, consulter MailHog et utiliser le lien/code reçu. N'utiliser que des adresses de test.

## Arrêt et remise à zéro

Depuis `lab/crapi/crapi-src/deploy/docker/` :

```bash
docker compose -f docker-compose.yml down
```

Les données sont conservées dans les volumes nommés. Pour recommencer avec une base vide, supprimer explicitement ces volumes après arrêt :

```bash
docker compose -f docker-compose.yml down -v
```

Cette seconde commande détruit les données du laboratoire crAPI. Vérifier le répertoire courant et le projet Compose avant de l'exécuter. Ne pas lancer cette commande sur d'autres projets Docker.

## Ressources de cartographie

Le dépôt officiel fournit une spécification OpenAPI dans `openapi-spec/crapi-openapi-spec.json` et une page décrivant le parcours normal (happy path). Après le démarrage :

1. parcourir l'application normalement et créer deux comptes de test A et B ;
2. capturer le flux d'inscription, connexion, profil, véhicule, mécanicien et communauté dans Caido/Burp ;
3. consulter la documentation OpenAPI/Swagger exposée par l'application ou importer la spécification officielle dans l'outil si disponible ;
4. comparer les opérations documentées aux requêtes réellement observées ;
5. noter méthodes, chemins, authentification, paramètres, rôle/compte, statut et observation.

Le dépôt crAPI et son fichier Compose évoluent. Relever le commit/date et les images utilisés dans le journal, puis vérifier les ports publiés avant chaque campagne. Le tag `latest` est mutable ; pour une reproductibilité stricte, figer un commit et les versions d'images après validation de l'installation.

## Références du projet

- Guide officiel d'installation : https://github.com/OWASP/crAPI/blob/develop/docs/setup.md
- Parcours normal : https://github.com/OWASP/crAPI/blob/develop/docs/happy-path.md
- Liste de défis : https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md

