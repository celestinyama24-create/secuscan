# Format du rapport JSON SecuScan

SecuScan produit un rapport JSON versionné. La version actuelle du contrat est
**1.2** et son schéma formel est disponible dans
[`schemas/report-1.2.schema.json`](../schemas/report-1.2.schema.json).

Le schéma décrit les métadonnées obligatoires, le résumé des constats, les
champs de chaque constat et les métadonnées facultatives d'engagement
(`client` et `reference`). Les identifiants de règles et les valeurs de
sévérité restent stables ; les champs supplémentaires sont tolérés au niveau
du rapport et des constats afin de préserver l'évolution compatible.

Un changement incompatible de la structure devra publier une nouvelle version
du schéma et incrémenter `schema_version`. Les consommateurs peuvent ainsi
valider leurs intégrations sans dépendre de détails internes du scanner.
