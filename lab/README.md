# Lab d'audit — OWASP Juice Shop v20.5.0

## 1. Objet et cadre

Ce laboratoire reproduit une cible web volontairement vulnérable, **OWASP Juice Shop v20.5.0**, utilisée comme support pratique du projet « Audit des applications à l'aide de Caido et Burp Suite » (module Cybersécurité et audit de sécurité, sujet I.1).

- **URL** : `http://127.0.0.1:3000`
- **Portée** : application web Angular + API REST (`/api/`, `/rest/`), base SQLite interne.
- **Cadre** : laboratoire local isolé, aucune donnée de production. Les tests doivent rester circonscrits à `127.0.0.1:3000`.
- **Autorisation** : même sur un lab local, conservez le modèle signé `templates/autorisation_test.md` dans le dossier de rendu.

> ⚠️ **Ne jamais exposer ce service sur le réseau de l'établissement ou sur Internet.** Le proxy et l'application ne doivent écouter que sur la boucle locale.

## 2. Prérequis

- Docker Engine ou Docker Desktop, avec le plugin **Docker Compose v2** (`docker compose version`).
- 8 Go de RAM recommandés ; 2 Go suffisent pour Juice Shop seul.
- Un navigateur dédié aux tests (profil séparé) et, pour la partie GUI, Burp Suite Community et/ou Caido.

## 3. Démarrage

Depuis le dossier `projet_audit/lab/` :

```bash
docker compose up -d
docker compose ps
```

Attendre que le conteneur soit `healthy` (20 à 60 secondes selon la machine), puis ouvrir :

```text
http://127.0.0.1:3000
```

Vérification rapide en ligne de commande :

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:3000/
# Réponse attendue : 200
```

## 4. Arrêt, redémarrage et réinitialisation

```bash
# Arrêt sans perte de l'état du conteneur
docker compose stop

# Redémarrage
docker compose start

# Arrêt + suppression du conteneur (l'état SQLite est perdu : repartir propre)
docker compose down

# Nouveau lab propre
docker compose up -d --force-recreate
```

Juice Shop stocke ses données dans le conteneur (SQLite). Un `docker compose down` suivi d'un `up -d` recrée donc un état neuf, ce qui est la méthode recommandée avant chaque campagne de tests ou pour rejouer les preuves.

## 5. Journaux et diagnostic

```bash
docker compose logs -f juice-shop
docker inspect --format='{{.State.Health.Status}}' juice-shop-audit
```

En cas de port déjà occupé :

```bash
ss -ltnp | grep ':3000'
# Arrêter le processus occupant, ou modifier le mapping de ports dans docker-compose.yml
```

## 6. Comptes et endpoints utiles pour l'audit

| Élément | Détail |
|---|---|
| URL cible | `http://127.0.0.1:3000` |
| Connexion | `POST /rest/user/login` (JSON `email`, `password`) |
| Inscription | `POST /api/Users` |
| Recherche (SQLi) | `GET /rest/products/search?q=...` |
| Image de profil par URL (SSRF) | `POST /profile/image/url` (`{"imageUrl":"..."}`) |
| Réinitialisation de mot de passe | `POST /rest/user/reset-password` |
| Question de sécurité | `GET /rest/user/security-question?email=...` |
| Paniers | `GET /rest/basket/:id` ; `PUT /api/BasketItems/:id` |
| Coupons | `PUT /rest/basket/:id/coupon/<code>` |
| Commentaires | `GET/POST /api/Feedbacks/` |
| Captcha | `GET /rest/captcha` |
| Endpoints publics | `/ftp/`, `/support/logs`, `/metrics`, `/api-docs` |
| Compte démo pour les tests de reset | `jim@juice-sh.op` / réponse de sécurité : `Samuel` |

## 7. Régénérer les preuves d'audit (scripts Python)

Les scripts sont conservés dans `audit/scripts/`. Ils écrivent dans `audit/evidence/` et `audit/results.json`.

```bash
cd projet_audit
python3 -m pip install requests  # si nécessaire
TARGET=http://127.0.0.1:3000 python3 audit/scripts/run_audit.py
TARGET=http://127.0.0.1:3000 python3 audit/scripts/run2.py
TARGET=http://127.0.0.1:3000 python3 audit/scripts/run3.py
```

> Les scripts créent des comptes, modifient des paniers et résolvent des défis. **Réinitialisez le lab avant une campagne officielle** et exécutez-les uniquement sur `127.0.0.1:3000`.

## 8. Variante sans Docker (dépannage)

Si Docker n'est pas disponible, utilisez une installation Node.js **22 LTS** (Juice Shop v20.5.0 déclare `engines.node: 22`) et l'archive officielle `juice-shop-20.5.0_node22_linux_x64.tgz`. Pour rester en boucle locale, vérifiez que le serveur écoute sur `127.0.0.1` (et non `0.0.0.0`) avant tout test. Cette variante est moins reproductible ; **Docker reste la méthode de référence du projet**.

## 9. Nettoyage et fin de mission

```bash
docker compose down
docker image rm bkimminich/juice-shop:v20.5.0  # optionnel
```

Les preuves et le rapport ne doivent contenir aucune donnée personnelle réelle : le lab est synthétique, mais anonymisez tout de même les captures avant diffusion.
