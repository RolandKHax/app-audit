# F10 — XXE (injection d'entité externe XML) sur l'interface de dépôt de fichier (B2B)

**Risque** : Lecture de fichiers du système de fichiers serveur par résolution d'entité externe  
**CWE** : CWE-611 (Déréférencement incorrect d'une entité XML externe)  
**Référentiels** : OWASP Top 10 2025 — A05 Injection ; ASVS 5.0 — V1.2 Injection Prevention, V5.2 File Upload and Content ; WSTG 4.2 — WSTG-INPV-07, WSTG-BUSL-09
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N — **6.5 (Moyen)**  
**Statut** : À RÉCONCILIER — une preuve brute antérieure montre une résolution XXE, mais le rejeu Burp dans le conteneur actuel ne la reproduit pas.
**Preuves** : `audit/evidence/T09_upload_xml_avec_entite_externe.txt` (ancienne exécution : le corps `410` contient `root:x:0:0...`) ; `captures/capture_F10_upload_410_no_file_content_A_MASQUER.png` (rejeu GUI actuel : `410` sans contenu XML ni fichier local)

## Constat
Une exécution antérieure, enregistrée dans la preuve brute, montre le contenu de `/etc/passwd` dans le titre de la réponse `410`, ce qui constitue une preuve de résolution d'entité dans cet environnement. Lors du rejeu Burp actuel sur le conteneur, le même type de requête reçoit `410 Gone`, mais la réponse ne reflète ni le XML ni `root:x:0:0`. Le chemin d'exécution diffère également (`/home/user/.local/opt/...` dans l'ancienne preuve contre `/juice-shop/...` dans le conteneur). La vulnérabilité n'est donc pas confirmée pour le runtime actuel tant que cette différence d'environnement/version n'est pas expliquée.

## Étapes de reproduction
1. S'authentifier (un cookie/jeton valide est requis sur cet endpoint dans notre configuration de test).
2. `POST /file-upload` avec un fichier `xxe.xml` de type `text/xml` contenant le DOCTYPE ci-dessus ciblant `file:///etc/passwd`.
3. Considérer la résolution XXE comme reproduite uniquement si la réponse contient effectivement `root:x:0:0:...` ou une autre preuve non ambiguë du fichier. Un `410` seul, comme dans le rejeu Burp actuel, ne confirme pas la faille.

## Impact
Lecture de fichiers arbitraires du serveur (fichiers de configuration, clés, codes sources, `/etc/passwd`), selon les droits du processus Juice Shop.

## Remédiation
- Désactiver la résolution des entités externes et des DTD dans le parseur XML (ex. `features: { 'http://apache.org/xml/features/disallow-doctype-decl': true }`).
- Préférer JSON aux documents XML entrants ; sinon valider strictement le schéma XML avant traitement.
- Supprimer ou protéger l'endpoint de dépôt B2B déprécié.

---
