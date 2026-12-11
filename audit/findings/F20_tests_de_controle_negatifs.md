# F20 — Contrôles négatifs : TRACE et XSS stocké via commentaires

**Risque** : Aucun — constats de non-vulnérabilité dans le périmètre testé  
**Statut** : NON VULNÉRABLE / CONTRÔLE NÉGATIF

## TRACE (méthode HTTP TRACE)
**Référentiels** : OWASP WSTG 4.2 — WSTG-CONF-06 (méthode TRACE)
**Preuves** : `audit/evidence/R3_08_trace.txt`  
**Constat** : `TRACE /` retourne `200` avec la page d'accueil de l'application (redirection SPA), sans refléter les en-têtes de la requête. La méthode TRACE n'est pas implémentée de manière réflexive : pas de risque de vol de cookie via XST dans cette configuration.

## XSS stocké via les commentaires (`POST /api/Feedbacks`)
**Référentiels** : OWASP Top 10 2025 — A05 Injection (contrôle négatif) ; ASVS 5.0 — V1.2 Injection Prevention ; WSTG 4.2 — WSTG-INPV-01, WSTG-INPV-02
**Preuves** : `audit/evidence/R2_02_stockage_commentaire_xss.txt`  
**Constat** : La publication d'un commentaire contenant `<iframe src="javascript:alert(document.domain)"></iframe>` est acceptée (`201`) mais le champ `comment` est stocké vide (`""`) : le contenu est neutralisé par le nettoyage HTML (`sanitize-html`) et le CAPTCHA. Le commentaire ne réapparaît pas dans la liste publique des commentaires. Aucun XSS stocké n'a été démontré par ce vecteur.

## Recommandation
Ces deux vecteurs doivent néanmoins être ré- testés manuellement dans le cadre du walkthrough utilisateur (Burp Repeater / Caido Replay), notamment sur d'autres surfaces de saisie (avis de produits, messages de réclamation, profil) où le nettoyage pourrait différer.

---