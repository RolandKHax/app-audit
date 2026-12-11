# F10 — XXE (injection d'entité externe XML) sur l'interface de dépôt de fichier (B2B)

**Risque** : Lecture de fichiers du système de fichiers serveur par résolution d'entité externe  
**CWE** : CWE-611 (Déréférencement incorrect d'une entité XML externe)  
**Référentiels** : OWASP Top 10 2025 — A05 Injection ; ASVS 5.0 — V1.2 Injection Prevention, V5.2 File Upload and Content ; WSTG 4.2 — WSTG-INPV-07, WSTG-BUSL-09
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N — **6.5 (Moyen)**  
**Statut** : CONFIRMÉ (résolution de l'entité confirmée)  
**Preuves** : `audit/evidence/T09_upload_xml_avec_entite_externe.txt` (le corps de la réponse `410` contient `root:x:0:0:root:/root:/bin/bash...`)

## Constat
L'endpoint de dépôt de fichier B2B (`POST /file-upload`, aujourd'hui déprécié et retournant `410 Gone`) traite le document XML déposé en résolvant les entités externes. Un document contenant `<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><root>&xxe;</root>` fait apparaître le contenu de `/etc/passwd` (commençant par `root:x:0:0:root:/root:/bin/bash...`) dans le corps de la réponse HTTP 410 (dans le titre de la page d'erreur). L'entité externe est donc résolue par le serveur : l'XXE est exploitable.

## Étapes de reproduction
1. S'authentifier (un cookie/jeton valide est requis sur cet endpoint dans notre configuration de test).
2. `POST /file-upload` avec un fichier `xxe.xml` de type `text/xml` contenant le DOCTYPE ci-dessus ciblant `file:///etc/passwd`.
3. Observer la réponse `410` dont le titre/intitulé d'erreur contient `root:x:0:0:...`.

## Impact
Lecture de fichiers arbitraires du serveur (fichiers de configuration, clés, codes sources, `/etc/passwd`), selon les droits du processus Juice Shop.

## Remédiation
- Désactiver la résolution des entités externes et des DTD dans le parseur XML (ex. `features: { 'http://apache.org/xml/features/disallow-doctype-decl': true }`).
- Préférer JSON aux documents XML entrants ; sinon valider strictement le schéma XML avant traitement.
- Supprimer ou protéger l'endpoint de dépôt B2B déprécié.

---