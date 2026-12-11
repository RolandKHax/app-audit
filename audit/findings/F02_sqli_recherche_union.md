# F02 — Injection SQL sur la recherche produits (exploitation UNION non démontrée)

**Risque** : Injection SQL sur le paramètre `q` de `/rest/products/search` ; extraction de la table Users non obtenue dans les preuves  
**CWE** : CWE-89 (Neutralisation incorrecte des éléments spéciaux utilisés dans une commande SQL)  
**Référentiels** : OWASP Top 10 2025 — A05 Injection ; ASVS 5.0 — V1.2 Injection Prevention ; WSTG 4.2 — WSTG-INPV-05  
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N — **7.5 (Élevé — potentiel)**  
**Statut** : **PARTIEL** — erreurs SQL déclenchées, extraction UNION non démontrée ; re-test nécessaire  
**Preuves** : `audit/evidence/T06_erreur_sql_recherche.txt`, `audit/evidence/T06_injection_booleenne_vrai.txt`, `audit/evidence/T06_injection_booleenne_faux.txt`, `audit/evidence/T06_extraction_union_des_comptes.txt`, `audit/evidence/R2_05_sqli_union_recherche.txt`, `audit/evidence/R3_02_sqli_union_users.txt`

## Constat

L'endpoint `GET /rest/products/search?q=...` construit une requête SQL à partir du paramètre `q`. Les tests montrent qu'une entrée contenant un guillemet simple ou une clause `UNION` déclenche des erreurs SQLite renvoyées par le serveur (`SQLITE_ERROR: incomplete input`, `SQLITE_ERROR: near "UNION": syntax error`), ce qui démontre que la donnée utilisateur atteint la requête sans paramétrage correct.

**En revanche, l'extraction de la table Users n'a pas été obtenue** :
- `apple' AND 1=1--` et `apple' AND 1=2--` ont tous deux retourné `500` (`incomplete input`) : le test booléen n'est pas concluant ;
- `... UNION SELECT ... FROM Users--` a retourné `500` (`syntax error` ou `Unexpected path` selon la variante) ;
- aucune ligne de Users, aucun e-mail et aucun hachage n'apparaît dans les preuves.

Le finding est donc conservé comme **partiel** : la faiblesse d'injection est très probable, mais l'impact de confidentialité (lecture de la table Users) n'est pas prouvé par les fichiers actuels. Le score CVSS 7.5 correspond au scénario d'extraction potentielle ; il devra être confirmé ou ajusté après re-test.

## Étapes de reproduction (à finaliser)

1. Vérifier le nombre de colonnes de la requête Products (le payload doit correspondre au `SELECT` d'origine).
2. Tester `GET /rest/products/search?q=apple` (témoin) → nombre de résultats attendu.
3. Tester `GET /rest/products/search?q=apple' AND 1=1--` puis `apple' AND 1=2--` ; comparer les réponses (200/500, nombre de résultats, contenu).
4. Tester une charge `UNION SELECT` correctement parenthésée et avec le bon nombre de colonnes, par exemple `x')) UNION SELECT id,email,password,role,deluxeToken,lastLoginIp,profileImage,totpSecret,isActive,0 FROM Users--`.
5. Capturer la réponse contenant les lignes Users (e-mails, rôles) et vérifier l'absence de données sensibles dans les colonnes mappées.

## Impact

- **Démontré** : erreurs SQL détaillées et comportement anormal sur la recherche (aide à l'exploitation, possible déni de service local).
- **Potentiel** : lecture de la base (comptes, hachages), si l'extraction UNION est confirmée.

## Remédiation

- Requêtes paramétrées uniquement (Sequelize/ORM) ; ne jamais concaténer `q` dans le SQL.
- Validation stricte et limitation de longueur du paramètre de recherche.
- Gestionnaire d'erreurs générique : ne jamais renvoyer `SQLITE_ERROR` ni la requête au client.
- Re-tester avec un payload adapté au schéma avant de clore le constat.

---

*Preuves à joindre : captures Repeater/Caido des requêtes témoin, booléennes et UNION, avec le code HTTP et le corps de réponse. Le constat ne doit pas être présenté comme « extraction réussie » tant que la preuve n'est pas produite.*
