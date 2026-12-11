# F16 — Messages d'erreur détaillés et traces de pile exposés (HTTP 500)

**Risque** : Divulgation d'informations internes (chemins système, requêtes SQL, stacktraces) facilitant la préparation d'attaques  
**CWE** : CWE-209 (Génération d'un message d'erreur contenant des informations sensibles)  
**Référentiels** : OWASP Top 10 2025 — A10 Mishandling of Exceptional Conditions ; OWASP API Top 10 2023 — API8 Security Misconfiguration ; ASVS 5.0 — V16.5 Error Handling ; WSTG 4.2 — WSTG-ERRH-01, WSTG-ERRH-02
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T11_erreur_500_commandes.txt`, `audit/evidence/T11_erreur_json_malforme.txt`, `audit/evidence/T09_upload_xml_avec_entite_externe.txt` (500 sur `/api/Orders/`, `SQLITE_ERROR` sur la recherche, stacktrace de l'upload XML)

## Constat
Les erreurs applicatives retournent des pages HTML détaillant les stacktraces (chemins complets de l'installation, `.../build/routes/...`), les requêtes SQL erronées (`SQLITE_ERROR: near "'%': syntax error`, `incomplete input`, `SELECTs to the left and right of UNION do not have the same number of result columns`), et le contenu brut de fichiers uploadés (XXE — voir F10).

## Étapes de reproduction
1. `GET /rest/products/search?q=apple'%20AND%201=1--` → `500` avec `SQLITE_ERROR: incomplete input`.
2. `GET /api/Orders/` → `500` avec `Error: Unexpected path: /api/Orders/`.
3. Relever les chemins de fichiers et requêtes SQL dans les réponses.

## Impact
Cartographie de l'arborescence serveur, compréhension du schéma de base de données, affinage des injections SQL et XXE.

## Remédiation
- Désactiver l'affichage des détails d'erreur en production (`NODE_ENV=production`, pas de stacktrace au client).
- Conserver les traces détaillées uniquement dans les journaux serveur internes, avec un identifiant d'erreur transmis au client.

---