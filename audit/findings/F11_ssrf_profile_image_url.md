# F11 — SSRF potentiel : fetch d'URL fournie par l'utilisateur sur /profile/image/url

**Risque** : Requêtes initiées par le serveur vers des cibles internes à partir d'une URL contrôlée par l'utilisateur  
**CWE** : CWE-918 (Demande de ressource côté serveur falsifiée — Server-Side Request Forgery)  
**Référentiels** : OWASP Top 10 2025 — A01 Broken Access Control (SSRF rattachée à cette catégorie en 2025) ; OWASP API Top 10 2023 — API7 Server Side Request Forgery (SSRF) ; ASVS 5.0 — V1.3 Sanitization ; WSTG 4.2 — WSTG-INPV-19
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L — **5.4 (Moyen)**  
**Statut** : PARTIELLEMENT CONFIRMÉ (code SSRF identifié ; exfiltration non observée dans ce harness)  
**Preuves** : `audit/evidence/R2_06_ssrf_listener.txt`, `audit/evidence/R3_04_ssrf_url_utilisateur.txt` ; code source `build/routes/profileImageUrlUpload.js` (`fetch(url)` sur `req.body.imageUrl`) ; flag `abused_ssrf_bug` dans `build/server.js` / `build/routes/verify.js` (défi `ssrfChallenge`)

## Constat
L'endpoint `POST /profile/image/url` récupère côté serveur l'image située à l'URL fournie dans le champ `imageUrl` via `fetch(url)`, avant de l'enregistrer et de l'associer au profil de l'utilisateur connecté. Le code contient une détection spécifique du défi SSRF (URL contenant `solve/challenges/server-side` pose le flag `abused_ssrf_bug`), ce qui confirme que le serveur effectue effectivement la requête réseau.

Lors de l'audit, une requête vers un listener local (`http://127.0.0.1:444x/ssrf-preuve.jpg`) n'a pas généré de réception côté listener (réponse `302` du serveur, aucun hit enregistré). L'exfiltration directe n'a donc pas été démontrée dans ce harness (contrainte de session/cookie côté client et/ou filtrage de sortie du processus Juice Shop). Le vecteur SSRF est néanmoins avéré par l'inspection du code et par le mécanisme de défi de l'application.

## Étapes de reproduction (à finaliser avec Burp Suite / Caido)
1. Positionner un listener HTTP/OAST (Burp Collaborator, Caido Automate, ou listener local) sur une adresse contrôlée.
2. `POST /profile/image/url` avec `{"imageUrl":"http://<votre-listener>/ssrf-preuve.jpg"}` et un jeton de session valide.
3. Vérifier la réception de la requête au listener (preuve d'exfiltration).

## Impact
Scannage du réseau interne, lecture de métadonnées de services internes (IMDS cloud, services locaux), exfiltration de données selon l'atteint réseau du serveur.

## Remédiation
- Interdire les schémas `http/https` vers des cibles internes (liste d'allowlist d'hôtes, blocage des adresses internes RFC 1918 / 169.254.0.0/16, localhost).
- Utiliser un parseur d'URL strict et valider la destination avant tout `fetch`.
- Surveiller les requêtes sortantes du serveur (logs d'accès, règles de pare-feu sortant).

---
*Preuves à joindre : capture du listener réceptionnant la requête du serveur (à produire dans le cadre du walkthrough utilisateur).*
