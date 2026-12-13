# CAPI-01 — Accès intercompte à la localisation d’un véhicule

**Statut : confirmé selon la séquence rapportée par l’auditeur; vérifier l’association des comptes avant diffusion.**  
**Sévérité provisoire : moyenne** — divulgation de la localisation et d’attributs associés d’un autre compte.  
**Catégorie : OWASP API Security Top 10 2023 — API1:2023 Broken Object Level Authorization (BOLA).**  
**Endpoint :** `GET /identity/api/v2/vehicle/{carId}/location`  
**Outil/date :** Caido, 13 décembre 2026; version à consigner.

## Description

L’API renvoie la localisation et les informations du propriétaire d’un véhicule à un compte authentifié qui n’en est pas propriétaire. Selon l’auditeur, la première requête utilise le jeton du compte B sur son véhicule, puis la seconde utilise le jeton du compte A sur le même UUID. Les deux réponses sont `200` et présentent les mêmes données.

## Preuve

- Témoin propriétaire B : `captures/capture_crapi_vehicle_location_B_own_car_200_A_MASQUER.png`.
- Requête de A sur le véhicule de B : `captures/capture_crapi_vehicle_location_A_reads_B_car_200_A_MASQUER.png`.
- Journal : `audit/crapi/journal_crapi.md`, ligne API-C-01.

Les originaux contiennent des jetons et des données personnelles. Ils ne doivent pas être publiés tels quels. Le compte A et le compte B doivent être vérifiés sans révéler leurs jetons; les noms, e-mails et coordonnées doivent être masqués dans les copies publiables.

## Impact

Un utilisateur authentifié peut consulter les coordonnées de localisation ainsi que des attributs du propriétaire associés au véhicule d’un autre compte. La portée observée est limitée au véhicule testé; aucun accès à d’autres véhicules n’est présumé.

## Reproduction contrôlée

1. Avec B, envoyer une requête à l’endpoint pour un véhicule appartenant à B et conserver la réponse `200` comme témoin.
2. Rejouer la même requête avec le Bearer propre à A et conserver exactement le même `carId`.
3. Comparer les statuts et les réponses. Dans l’observation consignée, A reçoit `200` et les mêmes données que B.

## Recommandations

- Vérifier côté serveur que le véhicule appartient à l’utilisateur authentifié avant de retourner sa localisation ou les données de son propriétaire.
- Charger l’objet au moyen d’une requête limitée au propriétaire (par exemple `vehicleId` **et** `userId`) plutôt que de faire confiance au seul identifiant fourni par le client.
- Ajouter des tests automatisés A/B pour chaque route qui lit ou modifie les véhicules et leurs données associées.
- Réduire la réponse aux seuls champs nécessaires à la fonction.

## Limites de la preuve

Le statut repose sur l’identification des sessions A et B déclarée par l’auditeur. Confirmer que les deux jetons appartiennent à deux comptes distincts et que le véhicule appartient à B avant de finaliser la cotation ou de publier les captures.
