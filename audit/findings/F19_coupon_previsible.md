# F19 — Code de réduction prévisible (hypothèse non confirmée)

**Risque** : Obtention de réductions non autorisées par prédiction du code de coupon — **hypothèse non validée**  
**CWE** : CWE-340 (Prévisibilité d'un numéro de sécurité) / CWE-639  
**Référentiels** : OWASP Top 10 2025 — A06 Insecure Design ; OWASP API Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows ; ASVS 5.0 — V2.3 Business Logic Security, V11.5 Random Values ; WSTG 4.2 — WSTG-BUSL-01  
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N — **4.3 (Moyen — hypothèse)**  
**Statut** : **NON CONFIRMÉ** — le code testé était incorrect (`404 Invalid coupon`) ; test à refaire avec `l}6D#hz3Tq`  
**Preuves** : `audit/evidence/R2_03_coupon_valide.txt`, `audit/evidence/R3_03_coupon_z85.txt`, `audit/evidence/T12_coupon_obsolete.txt`

## Constat

L'endpoint `PUT /rest/basket/:id/coupon/<code>` existe et retourne `404 Invalid coupon` pour un code erroné. Les tests réalisés avec le code `l$G<-hz3Tq` (ou `l$G%3C-hz3Tq`) ont tous été refusés :
- `R2_03` : `PUT /rest/basket/7/coupon/l$G%3C-hz3Tq` → `404 Invalid coupon` ;
- `R3_03` : le champ `coupon` du panier reste `null` ;
- `T12_coupon_obsolete` : `WMNSDY2019` → `404`, comportement attendu.

**L'hypothèse de prévisibilité n'est donc pas démontrée.** Le code testé (`l$G<-hz3Tq`) ne correspond pas à l'encodage Z85 de `DEC26-10` : le calcul de référence donne **`l}6D#hz3Tq`**. Le test a donc été réalisé avec un code invalide, ce qui explique le `404` ; il ne prouve ni la présence ni l'absence de la vulnérabilité. Aucun coupon valide n'a été appliqué ; le constat ne doit pas être compté parmi les vulnérabilités confirmées.

## Étapes de reproduction (à finaliser)

1. Utiliser l'encodage Z85 de référence : `DEC26-10` → `l}6D#hz3Tq` (12 mois × quelques pourcentages forment un espace très réduit).
2. Encoder URL correctement les caractères spéciaux (`}`, `#`) : `l%7D6D%23hz3Tq`.
3. Sur un panier neuf, `PUT /rest/basket/<id>/coupon/l%7D6D%23hz3Tq` → vérifier `200` et le champ `coupon`/`discount`.
4. Comparer avec un code aléatoire (témoin négatif) et vérifier si l'espace des codes est réellement prévisible.
5. Capturer la requête, la réponse et l'état du panier ; re-tester ensuite avec le mois suivant pour confirmer la règle de génération.

## Impact

- **Démontré** : aucun (le code testé est refusé).
- **Potentiel** : si un code prévisible est accepté, un client pourrait obtenir une réduction non consentie ; impact financier limité mais réel.

## Remédiation

- Générer les codes de coupon de manière aléatoire (CSPRNG) avec un espace suffisamment large.
- Stocker côté serveur la validité, l'usage unique et l'éligibilité ; ne pas déduire le code d'un motif temporel.
- Re-tester avant de qualifier le constat.

---

*Ce constat est une piste, pas une vulnérabilité confirmée. Il doit être présenté comme tel dans le rapport ou déplacé en annexe « tests non concluants ».*
