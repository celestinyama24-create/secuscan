# SecuScan

Analyseur statique de sécurité (SAST) pour les applications web **Python / Django / Flask**.
Il lit votre code source sans l'exécuter et signale les failles courantes, avec sévérité, ligne et correctif recommandé.

### Tableau de bord web

Le tableau de bord local est disponible en anglais par défaut, en français, en espagnol et en allemand. Utilisez le sélecteur EN / FR / ES / DE dans l'en-tête, ou ouvrez directement :

- `http://127.0.0.1:5000/?lang=en`
- `http://127.0.0.1:5000/?lang=fr`
- `http://127.0.0.1:5000/?lang=es`
- `http://127.0.0.1:5000/?lang=de`

Les pages de détail conservent la langue du rapport enregistré par défaut, mais le paramètre `?lang=en`, `?lang=fr`, `?lang=es` ou `?lang=de` permet de la remplacer. L'historique est paginé par 20 analyses par page ; la recherche par cible et le filtre de risque s'appliquent à tout l'historique et restent conservés lors du changement de page. Une visualisation présente aussi le nombre de constats des 10 dernières analyses, de la plus ancienne à la plus récente ; elle montre une évolution des volumes, pas un score de sécurité. Le tableau de bord reste en lecture seule et écoute uniquement sur `127.0.0.1`.

## Ce que SecuScan détecte

| Règle | Sévérité | Faille |
|---|---|---|
| `SQLI-001/002` | Critique | Injection SQL (f-string, concaténation, variable dans une requête, wrappers usuels `query_db`/`execute_query`/`run_query`) |
| `SEC-001` | Critique | Secret codé en dur (mot de passe, clé API, token) |
| `SEC-002` | Critique | Identifiants intégrés dans une URL de base de données |
| `CMD-001/002/003` | Critique / Haute | Injection de commandes (`os.system`, `subprocess` avec `shell=True`, `os.popen`, `asyncio.create_subprocess_shell`) |
| `XSS-001/002/003/010` | Haute / Moyenne | XSS (`mark_safe`, `render_template_string`, réponses HTML Flask/Django contenant des données de requête, filtre `|safe`) |
| `DESER-001/002` | Haute | Désérialisation non sûre (YAML non sûr, `pickle`, `dill`, `cloudpickle`, `joblib`, `shelve`, `torch.load` sans `weights_only=True`, `numpy.load` avec `allow_pickle=True`) |
| `ARCHIVE-001` | Haute | Extraction TAR sans filtre `data` explicite ou avec `fully_trusted` (risque de traversée de chemins selon la version Python) |
| `TMP-001` | Moyenne | Utilisation de `tempfile.mktemp()` sans création atomique du fichier (risque de course) |
| `PATH-001` | Haute | Traversée de répertoires (chemin de fichier contrôlé directement ou via des variables locales par une requête web) |
| `SSRF-001` | Haute | Destination issue d'une requête transmise à `requests`/`requests.api`, `httpx`, `urllib.request`, `aiohttp`, `urllib3`, `http.client` ou `socket` (formes reconnues) |
| `XSS-010` | Moyenne | Désactivation de l'auto-échappement Jinja (`|safe`, `{% filter safe %}`, `{% autoescape false %}` et `Environment(autoescape=False)`) dans les templates et environnements Jinja2 `.html`, `.htm`, `.jinja`, `.jinja2` et `.j2` |
| `REDIR-001` | Moyenne | Redirection Flask/Django dont la destination provient d'une donnée de requête |
| `XXE-001` | Haute | Activation explicite des entités externes SAX ou options dangereuses de `lxml.etree.XMLParser` |
| `CSRF-001` | Moyenne | Vue Django décorée avec `csrf_exempt` (à vérifier selon les protections alternatives) |
| `COOKIE-001` | Moyenne | Cookie de session/authentification sans attributs `Secure` et/ou `HttpOnly` explicites |
| `COOKIE-002` | Moyenne | Cookie sensible avec `SameSite=None` sans `Secure` |
| `UPLOAD-001` | Haute | Enregistrement d'un téléversement avec un nom fourni par l'utilisateur sans assainissement détecté |
| `UPLOAD-002` | Moyenne | Utilisation du type MIME déclaré par le client dans une décision de validation (à confirmer par une vérification indépendante du contenu) |
| `UPLOAD-003` | Info | Absence de limite Flask `MAX_CONTENT_LENGTH` repérée dans le code analysé malgré un téléversement |
| `TLS-001` | Haute | Vérification TLS désactivée (`verify=False`) |
| `TLS-002` | Haute | Création d'un contexte SSL avec `ssl._create_unverified_context()` sans validation des certificats |
| `TLS-003` | Haute | Utilisation explicite de protocoles SSL/TLS obsolètes (`SSLv2`, `SSLv3`, TLS 1.0 ou TLS 1.1) |
| `CRYPTO-001` | Moyenne | Utilisation de MD5 ou SHA-1 via `hashlib` sans `usedforsecurity=False` explicite |
| `JWT-001` | Critique | Décodage JWT avec vérification de signature désactivée |
| `JWT-002` | Haute | Utilisation de l'algorithme JWT non signé `none` |
| `CFG-001` | Moyenne | Paramètre `DEBUG=True` ou mode debug explicitement activé (à confirmer selon la configuration de production) |
| `CFG-003` | Moyenne | Politiques Django de référent et d'isolation inter-origines explicitement affaiblies |
| `EVAL-001/002` | Haute | `eval()` / `exec()` |
| `DEP-001` | Haute | Dépendance Python avec vulnérabilité connue (via pip-audit) |

Les diagnostics `PARSE-001` et `SCAN-IO-001` sont informatifs : ils signalent respectivement un fichier Python impossible à analyser (syntaxe/encodage) et un fichier inaccessible. Ils ne représentent pas une vulnérabilité confirmée, mais indiquent qu'une partie du code n'a pas été couverte.

## Compatibilité et distribution

La version courante prend en charge Python **3.10 à 3.14**. Python 3.9 n'est plus inclus dans la matrice de prise en charge. Les distributions source et wheel sont construites et validées dans la CI sur chaque version annoncée. Le paquet conserve sa licence propriétaire, déclarée avec l'identifiant SPDX `LicenseRef-Proprietary` et le fichier `LICENSE`.

## Installation

Installation de base :

```bash
pip install -e .
```

Options complémentaires :

```bash
pip install -e ".[security]"  # audit des dépendances
pip install -e ".[pdf]"       # export PDF
pip install -e ".[web]"       # tableau de bord local
```

## Langue de l'interface et des rapports

SecuScan prend en charge l'anglais (`en`), français (`fr`), espagnol (`es`) et allemand (`de`). L'anglais est la langue par défaut. Choisissez la langue pour une analyse :

```bash
secuscan ./mon-projet --language en
secuscan ./mon-projet --language fr
secuscan ./mon-projet --language es
secuscan ./mon-projet --language de
```

L'option courte `--lang` est également disponible. La variable d'environnement `SECU_SCAN_LANG` permet de définir la langue par défaut pour la session. Les codes de langue régionaux comme `fr_FR`, `fr-CA`, `es_ES` et `de-DE` sont normalisés.

Les identifiants de règles (par exemple `SQLI-001`) et les valeurs de gravité du JSON restent stables pour préserver l'intégration avec les outils existants. Les descriptions et correctifs destinés aux personnes, ainsi que les libellés des rapports PDF, suivent la langue choisie. Les descriptions d'avis provenant de bases externes de vulnérabilités peuvent rester dans leur langue d'origine.
### Historique des analyses en anglais, français, espagnol ou allemand

Les commandes d'historique respectent aussi `--language` / `--lang` :

```bash
secuscan --history --language en
secuscan --history --language fr
secuscan --history --language es
secuscan --history --language de
```

Les messages de sauvegarde et les erreurs de consultation de l'historique suivent la même langue.

## Détection des générateurs aléatoires non sûrs

La règle `CRYPTO-002` signale l'affectation de valeurs issues du module Python `random`
à des variables dont le nom indique un usage sensible (jeton, secret, mot de passe,
clé d'API, identifiant de session, nonce ou valeur CSRF). Le module `random` n'est
pas conçu pour générer des secrets imprévisibles. Utilisez le module `secrets`
(`token_urlsafe`, `token_bytes`, `randbelow`) ou `os.urandom()`.
Les usages ordinaires de `random` ne sont pas signalés.

La règle `CFG-003` signale `SECURE_REFERRER_POLICY="unsafe-url"`, qui peut divulguer l'URL complète lors d'une navigation vers un autre site, ainsi que `SECURE_CROSS_ORIGIN_OPENER_POLICY="unsafe-none"`, qui désactive l'isolation des contextes de navigation. Choisir une politique adaptée aux besoins de compatibilité, sans affaiblir inutilement les protections du navigateur.

### Cookies de session et CSRF Django

La règle `COOKIE-003` signale les paramètres `SESSION_COOKIE_SECURE=False` et
`CSRF_COOKIE_SECURE=False`, y compris dans les dictionnaires de configuration et
les affectations annotées. En production HTTPS, ces cookies doivent être transmis
uniquement sur des connexions sécurisées. Les configurations locales de développement
peuvent nécessiter des valeurs différentes.

La règle `COOKIE-004` signale `SESSION_COOKIE_HTTPONLY=False` : le navigateur peut alors exposer le cookie de session au JavaScript de la page. En production, conserver `SESSION_COOKIE_HTTPONLY=True`. Ce contrôle ne signale pas `CSRF_COOKIE_HTTPONLY=False`, qui peut être nécessaire lorsque l'application lit le jeton CSRF côté JavaScript.

### Configuration de déploiement Django

La règle `CFG-002` signale les configurations explicitement risquées : redirection HTTPS
désactivée, protection MIME désactivée, HSTS sans durée positive ou `ALLOWED_HOSTS`
ouvert à tous les hôtes. Ces réglages doivent être vérifiés pour l'environnement de
production ; les besoins du développement local peuvent différer.

## Utilisation

```bash
# Analyser le code source
secuscan ./mon-projet

# Analyser le code et les dépendances déclarées
secuscan ./mon-projet --dependencies

# Générer les rapports JSON et PDF
secuscan ./mon-projet --json --pdf rapport.pdf

# Faire échouer la commande dès une faille de sévérité moyenne
secuscan ./mon-projet --dependencies --fail-on moyenne
```

SecuScan recherche récursivement les fichiers `requirements*.txt` et les audite avec `pip-audit`. Il prend également en charge les fichiers de verrouillage standard PEP 751 (`pylock.*.toml`) via le mode `pip-audit --locked`.
L'audit interroge les bases publiques de vulnérabilités et nécessite une connexion Internet. Les dépendances du projet analysé ne sont pas installées ni exécutées par SecuScan.

Les fichiers `poetry.lock`, `Pipfile.lock` (Pipenv) et `uv.lock` ne sont pas lus directement par `pip-audit` et ne sont donc pas annoncés comme pris en charge. Pour ces gestionnaires, exportez les dépendances vers un fichier compatible `requirements.txt` avant l'audit.

La sortie JSON produit un rapport versionné contenant la cible, la date UTC de génération, le nombre total de constats, leur répartition par sévérité, le niveau de risque le plus élevé observé et le détail des constats avec leurs correctifs. Le niveau de risque reprend la sévérité la plus élevée trouvée ; SecuScan ne calcule pas de score numérique arbitraire. Le contrat du rapport 1.2 est décrit dans `docs/report-format.md` et formalisé par `schemas/report-1.2.schema.json`.

Codes de sortie : `0` = aucun constat au-dessus du seuil, `1` = constats détectés, `2` = erreur d'audit.

## Ligne de base, export SARIF et rapport client

### Ligne de base (`--baseline`)

Enregistrez le rapport d'un premier scan, puis comparez les scans suivants à cette référence :

```bash
secuscan ./mon-projet --json --no-history > baseline.json

# Scans suivants : seuls les NOUVEAUX constats sont signalés
secuscan ./mon-projet --baseline baseline.json
```

Avec une ligne de base :

- le rapport ne contient que les constats nouveaux par rapport à la référence ;
- les constats de la référence disparus du scan courant sont comptés comme **corrigés** ;
- le code de sortie ne tient compte que des nouveaux constats, ce qui permet de bloquer une CI sur les régressions sans être bloqué par la dette existante ;
- la clé d'un constat repose sur (règle, fichier, message) : un simple décalage de lignes n'est pas compté comme une régression.

### Export SARIF (`--sarif`)

```bash
secuscan ./mon-projet --sarif rapport.sarif
```

Le format SARIF 2.1.0 est celui de GitHub Code Scanning : il suffit de l'envoyer avec `github/codeql-action/upload-sarif` pour voir les constats dans l'onglet **Security** du dépôt et dans les pull requests.

### Rapport client (`--client`, `--engagement`)

```bash
secuscan ./mon-projet --client "ACME SARL" --engagement "AUD-2026-001" --pdf rapport-acme.pdf
```

Les métadonnées client et référence de mission sont inscrites dans le rapport JSON (`engagement`) et conservées dans l'historique : chaque analyse enregistrée reste rattachable à une mission.

## Tableau de bord web local

Installez l'option web puis démarrez le tableau de bord :

```bash
pip install -e ".[web]"
secuscan --web
```

Ouvrez ensuite **http://127.0.0.1:5000** dans votre navigateur. Pour choisir un autre port :

```bash
secuscan --web --port 5050
```

Le tableau de bord affiche les 20 dernières analyses de l'historique local, leur niveau de risque, le nombre de constats et le détail des vulnérabilités. Dans l'historique, utilisez la recherche pour retrouver une cible par son chemin et le filtre de risque pour isoler les analyses critiques, élevées, moyennes, faibles ou informatives ; les deux filtres peuvent être combinés et réinitialisés. Les commandes de filtrage sont disponibles en anglais, français, espagnol et allemand. Il est volontairement en lecture seule et écoute uniquement sur `127.0.0.1` : il n'expose pas le tableau de bord au réseau local ou à Internet. Il ne lance pas d'analyse depuis le navigateur.

## Historique des analyses

Chaque analyse est automatiquement enregistrée au format JSON dans `~/.secuscan/history` (dans le profil de l'utilisateur). Les rapports restent sur la machine et ne sont pas envoyés à un service externe. Sous POSIX, le dossier d'historique par défaut est protégé en mode `700` et les rapports en mode `600` afin de limiter l'accès aux autres comptes locaux.

```bash
# Afficher les analyses enregistrées
secuscan --history

# Afficher le rapport JSON d'une analyse précise
secuscan --show-history IDENTIFIANT

# Choisir un autre répertoire pour l'historique
secuscan ./mon-projet --history-dir ./mes-rapports

# Désactiver l'enregistrement pour une analyse
secuscan ./mon-projet --no-history
```

L'identifiant de chaque analyse est affiché après le scan. L'historique conserve le rapport structuré, la cible, la date, le niveau de risque et les constats. Les fichiers JSON peuvent être archivés ou exploités par d'autres outils.

## Limites connues

- L'analyse du code repose sur des règles statiques et une analyse partielle et conservative des flux de données : propagation locale, branches, helpers, certains attributs d'instances et appels directs à des fonctions importées entre modules sont suivis lorsque leur résumé statique est disponible. Il ne s'agit pas d'une analyse complète de programme ; les appels indirects complexes, imports dynamiques et chaînes de wrappers non résolues peuvent échapper à l'analyse.
- L'audit des dépendances prend en charge `requirements*.txt` et les fichiers PEP 751 `pylock.*.toml`. Les formats natifs `poetry.lock`, `Pipfile.lock` et `uv.lock` ne sont pas pris en charge directement.
- La sévérité DEP-001 est fixée à « haute » car le format JSON standard de pip-audit ne fournit pas toujours une sévérité CVSS exploitable. L'identifiant de vulnérabilité et les versions corrigées sont affichés lorsqu'ils sont disponibles.
- Les constats doivent être vérifiés par un humain avant toute décision de mise en production.

- La règle SSRF couvre plusieurs formes d'appels reconnues à `requests` (y compris `requests.api`), `httpx`, `urllib.request`, `aiohttp`, `urllib3` (`request` et `urlopen` sur `PoolManager`) ainsi que `http.client` et les sockets. Elle suit aussi les paramètres contaminés transmis à des fonctions importées entre modules lorsque leur résumé est disponible ; les wrappers indirects ou dynamiques peuvent encore échapper à l'analyse. Le constat ne prouve pas à lui seul l'absence de validation d'hôte ou de redirection.
- La règle XXE cible l'activation explicite des entités externes SAX et les options dangereuses `resolve_entities=True` / `load_dtd=True` de `lxml.etree.XMLParser` ; elle ne couvre pas tous les parseurs XML ni toutes les configurations possibles.
- `CSRF-001` signale l'exemption `csrf_exempt` mais ne sait pas vérifier si une authentification par jeton ou une autre protection appropriée est appliquée.
- `REDIR-001` suit les destinations provenant des paramètres de requête vers `redirect()` de Flask ou Django ; il ne valide pas toutes les méthodes de construction d'URL ni les contrôles de redirection externes.
- `COOKIE-001` cible les noms de cookies qui semblent liés à une session ou à une authentification ; le contexte complet du navigateur et du déploiement doit être vérifié.

## Tests

```bash
pip install pytest
pytest
```

## Validation sur un projet de référence

Le workflow GitHub Actions **Reference security scan** analyse automatiquement après les changements du moteur, ou sur demande, deux instantanés épinglés : le projet Django volontairement vulnérable [PyGoat](https://github.com/vulnerable-apps/pygoat) et l'application Flask d'entraînement [Flask WebGoat](https://github.com/ShiftLeftSecurity/flask-webgoat).

Le workflow télécharge uniquement les sources, n'installe pas les dépendances des projets cibles et n'exécute aucune application. Il conserve deux rapports JSON comme artefacts GitHub pendant 30 jours. Ces benchmarks permettent de suivre les constats au fil des évolutions ; ils ne constituent ni une certification ni une preuve d'absence de faux négatifs.

## Licence

SecuScan est un logiciel propriétaire. **Tous droits réservés.** Aucune autorisation de copier, modifier, redistribuer ou exploiter le logiciel, notamment à des fins commerciales, n'est accordée sans autorisation écrite préalable du titulaire des droits. Consultez le fichier `LICENSE` à la racine du dépôt.
