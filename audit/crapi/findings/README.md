# Constats crAPI

Ce dossier contient les constats crAPI confirmés par les tests consignés dans `audit/crapi/journal_crapi.md`. Ils restent séparés des constats F01–F20 de Juice Shop.

- Ne pas copier les résultats/challenges attendus du projet OWASP comme s'ils étaient des observations.
- Un constat confirmé doit citer une preuve du journal `audit/crapi/journal_crapi.md` et une capture/requête archivée.
- Utiliser des identifiants `CAPI-01`, `CAPI-02`, etc. distincts des fiches `F01–F20` de Juice Shop.
- Pour les résultats partiels, non confirmés ou négatifs, les consigner dans le journal avec leur portée et leur limite ; ne pas les compter comme vulnérabilités confirmées.

## CAPI-01 — BOLA sur la localisation d'un véhicule

La fiche `CAPI-01_BOLA_localisation_vehicule.md` documente l'accès du compte A au véhicule du compte B observé en `200`. Le statut est confirmé selon l'association A/B rapportée par l'auditeur; vérifier les comptes puis anonymiser les jetons et les données personnelles dans les preuves avant diffusion.


