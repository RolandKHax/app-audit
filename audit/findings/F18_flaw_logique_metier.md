# F18 — Quantité négative acceptée et checkout d'un panier vide

**Risque** : Manipulation potentielle du calcul du panier et validation insuffisante du checkout
**CWE** : CWE-840 (Métriques métier implémentées de manière insuffisamment robustes)  
**Référentiels** : OWASP Top 10 2025 — A06 Insecure Design ; OWASP API Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows ; ASVS 5.0 — V2.3 Business Logic Security ; WSTG 4.2 — WSTG-BUSL-01, WSTG-BUSL-06
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N — **4.3 (Moyen)**  
**Statut** : CONFIRMÉ. L'auditeur précise que le panier était vide avant le checkout. La capture montre le checkout réussi et l'état vide après ; l'état préalable n'est pas visible dans la capture.
**Preuves** : `audit/evidence/T12_quantite_negative.txt`, `audit/evidence/T12_verification_quantite.txt`, `audit/evidence/T12_commande_panier_vide.txt`, `captures/capture_F18_negative_quantity_api_A_MASQUER.png`, `captures/capture_F18_negative_quantity_ui.png`, `captures/capture_F18_checkout_basket6_200_A_MASQUER.png`, `captures/capture_F18_basket6_after_checkout_A_MASQUER.png`

## Constat

- Une mise à jour avec `quantity: -5` est acceptée (`200`) et la valeur apparaît dans la réponse et l'interface. Cela confirme une validation métier insuffisante.
- L'auditeur confirme que le panier était vide avant le checkout. La requête répond `200` avec un identifiant de confirmation ; le GET suivant montre un panier vide. La capture ne montre pas séparément l'état pré-checkout, donc le rapport précise que cette précondition est rapportée par l'auditeur.

## Étapes de reproduction

1. Mettre à jour un article avec `quantity: -5` → la réponse `200` contient `quantity: -5`.
2. Relire le panier ou l'interface pour confirmer que la valeur négative a persisté.
3. Avec un panier vide confirmé avant l'essai, envoyer `POST /rest/basket/<id>/checkout` → réponse `200` et identifiant de commande ; relire le panier.

## Impact

La quantité négative peut fausser les calculs du panier. Le checkout d'un panier vide est accepté ; aucun débit ou remboursement indu n'a été démontré.

## Remédiation

- Valider les quantités (entier positif, borne supérieure par article et par utilisateur).
- Rejeter toute commande dont le panier est vide ou dont le total est inférieur à zéro.
