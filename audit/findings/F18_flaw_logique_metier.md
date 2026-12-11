# F18 — Failles de logique métier : quantité de panier négative et commande d'un panier vide

**Risque** : Manipulation du prix total de commande (quantités négatives) et passage de commande sans article  
**CWE** : CWE-840 (Métriques métier implémentées de manière insuffisamment robustes)  
**Référentiels** : OWASP Top 10 2025 — A06 Insecure Design ; OWASP API Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows ; ASVS 5.0 — V2.3 Business Logic Security ; WSTG 4.2 — WSTG-BUSL-01, WSTG-BUSL-06
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N — **4.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T12_quantite_negative.txt`, `audit/evidence/T12_commande_panier_vide.txt`, `audit/evidence/T12_verification_quantite.txt` (quantité `-5` acceptée et stockée ; commande de panier vide retournant `200`)

## Constat
- L'ajout d'un article avec une quantité négative (`-5`) est accepté et stocké, ce qui peut réduire artificiellement le total d'une commande (défi « Payback Time » — commande avec prix total négatif).
- Le passage en commande d'un panier vide retourne `200 OK` (aucune règle métier n'exige au moins un article).

## Étapes de reproduction
1. Ajouter au panier un article avec `quantity: -5` → accepté, stocké.
2. Passer la commande d'un panier vide → `200 OK`.

## Impact
Réduction frauduleuse du montant d'une commande ; commandes vides encombrant le système de traitement.

## Remédiation
- Valider les quantités (entier positif, borne supérieure par article et par utilisateur).
- Rejeter toute commande dont le panier est vide ou dont le total est inférieur à zéro.

---