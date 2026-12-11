# F06 — BOLA : modification d'un article de panier appartenant à un autre utilisateur

**Risque** : Modification des articles du panier d'un tiers (quantité, produit)  
**CWE** : CWE-639  
**Référentiels** : OWASP Top 10 2025 — A01 Broken Access Control ; OWASP API Top 10 2023 — API1 Broken Object Level Authorization (BOLA) ; ASVS 5.0 — V8.2 General Authorization Design, V8.3 Operation Level Authorization ; WSTG 4.2 — WSTG-ATHZ-04
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N — **4.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/R2_08_bola_panier_tiers.txt`, `audit/evidence/R3_06_bola_item_panier.txt` (compte A modifie l'item 10 du panier 8 du compte B : quantité 200 OK)

## Constat
L'endpoint `PUT /api/BasketItems/:id` met à jour un article de panier identifié par son identifiant sans vérifier que cet article appartient au panier de l'utilisateur authentifié. Le compte A a modifié l'article 10 (Produit 1, panier 8, qty 1) du compte B pour lui affecter les quantités 2 puis 5 : les deux appels retournent `200 {"status":"success",...,"quantity":2}` puis `"quantity":5`. Le panier de B est ainsi altéré par A.

## Étapes de reproduction
1. S'authentifier avec le compte A.
2. Repérer un identifiant d'article de panier appartenant au compte B (panier 8, item 10).
3. `PUT /api/BasketItems/10` avec `{"quantity":5}` et le jeton de A → `200 OK`, l'article est modifié.

## Impact
Altération du panier d'un autre client (quantités, produit), possibilité de passer commande pour le compte d'autrui ou de rendre son panier inutilisable.

## Remédiation
- Vérifier l'appartenance de l'article de panier à l'utilisateur connecté avant toute mise à jour (`BasketItem.BasketId` doit appartenir à un panier de l'utilisateur).
- Appliquer le contrôle d'accès objet sur toutes les routes mutatives de l'API.

---