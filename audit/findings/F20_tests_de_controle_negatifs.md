# F20 — Contrôles négatifs : TRACE et XSS stocké via commentaires

**Risque** : Aucun constat exploitable sur les vecteurs testés
**Statut** : CONTRÔLE NÉGATIF

## TRACE (méthode HTTP TRACE)

**Référentiels** : OWASP WSTG 4.2 — WSTG-CONF-06 (méthode TRACE)
**Preuves** : `audit/evidence/R3_08_trace.txt`, `audit/evidence/BURP_2026-12-13_F20_TRACE.txt`, `captures/capture_F20_TRACE_caido_clean_A_MASQUER.png`.
**Constat** : `TRACE /` retourne `200` avec le HTML de la page d'accueil, sans refléter le marqueur `X-Test-Trace: marker-123`. La capture Caido récente montre une requête propre avec un seul `Host` et un seul `Connection`, ainsi que la réponse `200`. Aucune preuve de XST n'est observée. Masquer l'e-mail de test visible avant diffusion.

## XSS stocké via les commentaires (`POST /api/Feedbacks`)

**Référentiels** : OWASP Top 10 2025 — A05 Injection (contrôle négatif) ; ASVS 5.0 — V1.2 Injection Prevention ; WSTG 4.2 — WSTG-INPV-01, WSTG-INPV-02
**Preuves** : `audit/evidence/R2_02_stockage_commentaire_xss.txt` et résultats Burp collés le 13 décembre 2026.
**Constat** : La publication d'un commentaire contenant `<iframe src="javascript:alert(document.domain)"></iframe>` est acceptée (`201`), mais le champ `comment` est stocké vide (`""`) et reste vide dans le GET de la liste. Aucun XSS stocké n'a été démontré par ce vecteur.

## Recommandation

Ces contrôles négatifs couvrent uniquement les vecteurs testés. D'autres surfaces de saisie (avis de produits, réclamations, profil) peuvent nécessiter des vérifications distinctes.
