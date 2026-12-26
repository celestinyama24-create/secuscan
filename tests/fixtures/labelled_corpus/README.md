# Corpus de sécurité labellisé

Ce corpus est un jeu de régression **curaté dans le dépôt**. Chaque fichier est un petit cas synthétique dont l'étiquette est définie par son emplacement :

- `vulnerable/` : le scanner doit produire au moins une règle attendue pour le risque illustré.
- `clean/` : le scanner ne doit produire aucune alerte de sécurité.

Les cas vulnérables couvrent l'injection SQL, le XSS réfléchi, la SSRF et l'injection de commande. Les cas propres couvrent les requêtes SQL paramétrées, les URL constantes et les réponses explicitement en texte brut.

Ce corpus ne constitue pas encore un benchmark indépendant représentatif de la production. Les étiquettes décrivent les exemples synthétiques, pas une validation humaine de projets tiers. Les métriques agrégées seront ajoutées dans une étape distincte.
