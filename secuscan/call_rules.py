"""Rule handlers used by the AST visitor's call dispatcher."""

from __future__ import annotations

import ast
import re

from .rule_constants import SECRET_NAMES, SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SQL_SINKS


class _CallRulesMixin:
        def _check_call_crypto_archive(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
            # Python's pseudo-random generator is predictable and must not create
            # authentication credentials, session identifiers or security nonces.
            if (
                self._security_sensitive_assignment
                and module == "random"
                and method in {"random", "randint", "randrange", "choice", "choices", "getrandbits", "uniform"}
            ):
                self._flag(
                    node, "CRYPTO-002", SEV_HIGH,
                    f"random.{method}() est utilisé pour produire une valeur liée à la sécurité ; le générateur n'est pas cryptographiquement sûr.",
                    "Utiliser secrets.token_urlsafe(), secrets.token_bytes(), secrets.randbelow() ou os.urandom() selon le besoin.",
                )
    
            # MD5 and SHA-1 are unsuitable for security-sensitive hashing.
            # hashlib exposes usedforsecurity=False for legitimate compatibility uses.
            if module == "hashlib" and method in {"md5", "sha1"}:
                used_for_security = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "usedforsecurity"),
                    None,
                )
                explicitly_non_security = (
                    isinstance(used_for_security, ast.Constant)
                    and used_for_security.value is False
                )
                if not explicitly_non_security:
                    self._flag(
                        node, "CRYPTO-001", SEV_MEDIUM,
                        f"Utilisation de hashlib.{method} : cet algorithme n'est pas adapté à un usage cryptographique de sécurité.",
                        "Pour les empreintes de sécurité, préférer SHA-256 ou SHA-3. Pour les mots de passe, utiliser une fonction dédiée comme Argon2id, scrypt ou PBKDF2.",
                    )
    
            # Reject explicitly obsolete TLS protocol versions when constructing a context.
            if module == "ssl" and method == "SSLContext":
                legacy_protocols = {
                    "PROTOCOL_SSLv2", "PROTOCOL_SSLv3",
                    "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1",
                }
    
                def is_legacy_protocol(argument: ast.AST) -> bool:
                    if isinstance(argument, ast.Attribute) and argument.attr in legacy_protocols:
                        return (
                            isinstance(argument.value, ast.Name)
                            and self.module_aliases.get(argument.value.id, argument.value.id) == "ssl"
                        )
                    if isinstance(argument, ast.Name):
                        return self.imported_names.get(argument.id) in {
                            f"ssl.{protocol}" for protocol in legacy_protocols
                        }
                    return False
    
                if any(is_legacy_protocol(argument) for argument in node.args[:1]):
                    self._flag(
                        node, "TLS-003", SEV_HIGH,
                        "Création d'un contexte avec une version SSL/TLS obsolète et vulnérable.",
                        "Utiliser ssl.create_default_context() ou ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) et définir une version minimale moderne si nécessaire.",
                    )
    
            # JWT verification must never be disabled for untrusted tokens.
            if module == "jwt" and method == "decode":
                verify_disabled = any(
                    keyword.arg == "verify"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is False
                    for keyword in node.keywords
                )
                options = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "options"),
                    None,
                )
                if isinstance(options, ast.Dict):
                    verify_disabled = verify_disabled or any(
                        isinstance(key, ast.Constant)
                        and key.value == "verify_signature"
                        and isinstance(value, ast.Constant)
                        and value.value is False
                        for key, value in zip(options.keys, options.values)
                    )
                if verify_disabled:
                    self._flag(
                        node, "JWT-001", SEV_CRITICAL,
                        "Le décodage JWT désactive explicitement la vérification de signature.",
                        "Ne jamais désactiver verify_signature pour un jeton non fiable ; vérifier la signature avec une liste d'algorithmes autorisés et une clé de confiance.",
                    )
    
            # The unsecured JWT algorithm "none" must not be accepted or emitted.
            if module == "jwt" and method in {"encode", "decode"}:
                for keyword in node.keywords:
                    if keyword.arg not in {"algorithm", "algorithms"}:
                        continue
                    value = keyword.value
                    candidates = (
                        value.elts if isinstance(value, (ast.List, ast.Tuple))
                        else [value]
                    )
                    if any(
                        isinstance(candidate, ast.Constant)
                        and isinstance(candidate.value, str)
                        and candidate.value.lower() == "none"
                        for candidate in candidates
                    ):
                        self._flag(
                            node, "JWT-002", SEV_HIGH,
                            "L'algorithme JWT non signé « none » est explicitement configuré.",
                            "Refuser l'algorithme none et imposer un algorithme de signature fort et explicitement autorisé, par exemple HS256 ou RS256 selon votre gestion des clés.",
                        )
                        break
    
            # Tar archives can write outside the extraction directory when the
            # legacy fully-trusted extraction behavior is used (notably Python < 3.14).
            is_tar_extraction = (
                module == "tarfile" and method in {"extract", "extractall"}
            ) or (
                isinstance(func, ast.Attribute)
                and func.attr in {"extract", "extractall"}
                and isinstance(func.value, ast.Name)
                and func.value.id in self.tar_archive_names
            ) or (
                isinstance(func, ast.Attribute)
                and func.attr in {"extract", "extractall"}
                and isinstance(func.value, ast.Call)
                and self._call_target(func.value.func) == ("tarfile", "open")
            )
            if is_tar_extraction:
                extraction_filter = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "filter"),
                    None,
                )
                safe_filter = (
                    isinstance(extraction_filter, ast.Constant)
                    and extraction_filter.value == "data"
                )
                if not safe_filter:
                    self._flag(
                        node, "ARCHIVE-001", SEV_HIGH,
                        "Extraction TAR sans filtre de sécurité explicite : des chemins ou liens malveillants peuvent écrire hors du dossier cible sur les versions Python concernées.",
                        "Utiliser extractall(..., filter='data') ou extract(..., filter='data') et valider séparément la destination d'extraction.",
                    )
    
    
    
        def _check_call_data_flow_network(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
            # Suit les mutations explicites des dictionnaires qui stockent des fragments SQL.
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                container_name = func.value.id
                if func.attr == "update":
                    updated_keys: set[str | int] = set()
                    items = self.dynamic_sql_container_items.setdefault(container_name, {})
                    if node.args:
                        source = node.args[0]
                        if isinstance(source, ast.Dict):
                            for key_node, value in zip(source.keys, source.values):
                                if isinstance(key_node, ast.Constant) and isinstance(key_node.value, (str, int)):
                                    key = key_node.value
                                    updated_keys.add(key)
                                    kind = self._dynamic_sql_kind(value)
                                    if kind:
                                        items[key] = kind
                                    else:
                                        items.pop(key, None)
                        elif isinstance(source, ast.Name):
                            updated_keys.update(self.known_sql_container_keys.get(source.id, set()))
                            for key in updated_keys:
                                kind = self.dynamic_sql_container_items.get(source.id, {}).get(key)
                                if kind:
                                    items[key] = kind
                                else:
                                    items.pop(key, None)
                    for keyword in node.keywords:
                        if keyword.arg is not None:
                            updated_keys.add(keyword.arg)
                            kind = self._dynamic_sql_kind(keyword.value)
                            if kind:
                                items[keyword.arg] = kind
                            else:
                                items.pop(keyword.arg, None)
                    if updated_keys:
                        self.known_sql_container_keys.setdefault(container_name, set()).update(updated_keys)
                elif func.attr == "setdefault" and len(node.args) >= 1:
                    key_node = node.args[0]
                    if isinstance(key_node, ast.Constant) and isinstance(key_node.value, (str, int)):
                        key = key_node.value
                        known_keys = self.known_sql_container_keys.setdefault(container_name, set())
                        if key not in known_keys:
                            known_keys.add(key)
                            if len(node.args) >= 2:
                                kind = self._dynamic_sql_kind(node.args[1])
                                if kind:
                                    self.dynamic_sql_container_items.setdefault(container_name, {})[key] = kind
    
            # Une fonction locale peut transmettre un paramètre à un sink.
            # Le signal n'est propagé que si l'argument réel est lui-même contaminé.
            imported_summaries = self.external_function_taint_summaries.get((module or "", method or ""), [])
            local_summaries = self.function_taint_summaries.get(method or "", []) if module is None else []
            for summary in [*local_summaries, *imported_summaries]:
                index = summary["index"]
                parameter_name = summary["name"]
                argument = node.args[index] if index < len(node.args) else None
                if argument is None:
                    argument = next(
                        (keyword.value for keyword in node.keywords if keyword.arg == parameter_name),
                        None,
                    )
                if argument is None:
                    continue
                if self._contains_request_path(argument):
                    for finding in summary["path_findings"]:
                        self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)
                is_dynamic_sql = self._contains_dynamic_sql(argument)
                if is_dynamic_sql:
                    for finding in summary["sql_findings"]:
                        self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)
            self._check_untrusted_file_path(node, module, method)
    
            # SSRF : une URL issue d'une requête est transmise directement à un client HTTP.
            url_expression = None
            is_http_sink = False
            if module in {"requests", "requests.api", "httpx"} and method in {
                "get", "post", "put", "patch", "delete", "head", "options", "request"
            }:
                is_http_sink = True
                url_index = 1 if method == "request" else 0
                url_expression = node.args[url_index] if len(node.args) > url_index else None
            elif module == "urllib.request" and method in {"urlopen", "urlretrieve"}:
                is_http_sink = True
                url_expression = node.args[0] if node.args else None
            elif module == "http.client" and method in {"HTTPConnection", "HTTPSConnection"}:
                # Le nom d'hôte est une destination réseau contrôlable, même sans URL complète.
                is_http_sink = True
                url_expression = node.args[0] if node.args else next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "host"),
                    None,
                )
            elif module == "aiohttp" and method in {"request", "get", "post", "put", "patch", "delete", "head", "options"}:
                is_http_sink = True
                url_index = 1 if method == "request" else 0
                url_expression = node.args[url_index] if len(node.args) > url_index else None
            elif module == "urllib3" and method in {"request", "urlopen"}:
                is_http_sink = True
                # PoolManager.request/urlopen prennent (method, url, ...).
                url_expression = node.args[1] if len(node.args) > 1 else None
            elif module == "socket" and method == "create_connection":
                # socket.create_connection() reçoit (host, port) ; le tuple doit
                # être inspecté pour suivre une destination contrôlée par la requête.
                is_http_sink = True
                url_expression = node.args[0] if node.args else None
    
            # Couvre les appels chaînés aiohttp.ClientSession().get(...) et
            # urllib3.PoolManager().request(...), sans supposer le type de tout objet.
            if (
                not is_http_sink
                and isinstance(func, ast.Attribute)
                and (
                    (isinstance(func.value, ast.Name) and func.value.id in self.http_client_types)
                    or (isinstance(func.value, ast.Attribute) and ast.unparse(func.value) in self.http_client_attrs)
                )
            ):
                client_type = (
                    self.http_client_types[func.value.id]
                    if isinstance(func.value, ast.Name)
                    else self.http_client_attrs[ast.unparse(func.value)]
                )
                supported_methods = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
                if (
                    method in supported_methods and client_type != "urllib3.PoolManager"
                ) or (
                    method in {"request", "urlopen"} and client_type == "urllib3.PoolManager"
                ):
                    is_http_sink = True
                    url_index = 1 if method in {"request", "urlopen"} else 0
                    url_expression = node.args[url_index] if len(node.args) > url_index else None
    
            if (
                not is_http_sink
                and isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Call)
            ):
                receiver_module, receiver_method = self._call_target(func.value.func)
                if (
                    receiver_module in {"requests", "httpx"}
                    and receiver_method in {"Session", "Client", "AsyncClient"}
                    and method in {"get", "post", "put", "patch", "delete", "head", "options", "request"}
                ):
                    is_http_sink = True
                    url_index = 1 if method == "request" else 0
                    url_expression = node.args[url_index] if len(node.args) > url_index else None
                elif receiver_module == "aiohttp" and receiver_method == "ClientSession" and method in {
                    "get", "post", "put", "patch", "delete", "head", "options", "request"
                }:
                    is_http_sink = True
                    url_index = 1 if method == "request" else 0
                    url_expression = node.args[url_index] if len(node.args) > url_index else None
                elif receiver_module == "urllib3" and receiver_method == "PoolManager" and method in {"request", "urlopen"}:
                    is_http_sink = True
                    url_expression = node.args[1] if len(node.args) > 1 else None
            if is_http_sink:
                for keyword in node.keywords:
                    if keyword.arg in {"url", "uri", "host"}:
                        url_expression = keyword.value
                        break
                if url_expression is not None and self._contains_request_path(url_expression):
                    self._flag(
                        node, "SSRF-001", SEV_HIGH,
                        "Une URL contrôlée par une donnée de requête est transmise à un client HTTP ; une requête vers un service interne ou une adresse non prévue est possible.",
                        "Appliquer une liste d'hôtes autorisés, valider le schéma et l'adresse résolue, bloquer les plages privées/métadonnées selon le besoin et contrôler les redirections.",
                    )
    
            # Open redirect : une destination issue d'une requête est transmise à redirect().
            if (
                (module in {"flask", "django.shortcuts"} and method == "redirect")
                or (module == "django.http" and method == "HttpResponseRedirect")
                or (module in {"starlette.responses", "fastapi.responses"} and method == "RedirectResponse")
            ):
                destination = node.args[0] if node.args else None
                for keyword in node.keywords:
                    if keyword.arg in {"location", "url"}:
                        destination = keyword.value
                        break
                local_route_builder = (
                    isinstance(destination, ast.Call)
                    and self._call_target(destination.func) in {
                        ("flask", "url_for"),
                        ("django.urls", "reverse"),
                    }
                )
                if (
                    destination is not None
                    and not local_route_builder
                    and self._contains_request_path(destination)
                ):
                    self._flag(
                        node, "REDIR-001", SEV_MEDIUM,
                        "La destination d'une redirection dépend d'une donnée de requête ; un contrôle du seul netloc ne valide pas le schéma et peut laisser passer une destination dangereuse.",
                        "Pour une redirection relative, vérifier que scheme et netloc sont tous deux vides après parsing ; sinon, n'accepter que http/https et des hôtes explicitement autorisés avant la redirection.",
                    )
    
    
        def _check_call_xml_cookie_command(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
            # XXE : activation explicite des entités générales ou paramétriques SAX.
            if method == "setFeature" and len(node.args) >= 2:
                feature, enabled = node.args[0], node.args[1]
                if (
                    self._is_external_entity_feature(feature)
                    and isinstance(enabled, ast.Constant)
                    and enabled.value is True
                ):
                    self._flag(
                        node, "XXE-001", SEV_HIGH,
                        "Le parseur XML active les entités externes SAX ; un document XML non fiable peut provoquer une lecture de ressources locales ou des requêtes externes.",
                        "Désactiver les entités externes et utiliser un parseur durci, par exemple defusedxml, pour traiter les documents non fiables.",
                    )
    
            # XXE : options dangereuses déclarées directement dans XMLParser(...).
            if method in {"XMLParser", "XMLPullParser"} and module in {"lxml.etree", "etree"}:
                enabled_options = {"resolve_entities", "load_dtd"}
                if any(
                    keyword.arg in enabled_options
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                    for keyword in node.keywords
                ):
                    self._flag(
                        node, "XXE-001", SEV_HIGH,
                        "Le parseur lxml active explicitement la résolution d'entités ou le chargement des DTD ; un XML non fiable peut accéder à des ressources locales ou externes.",
                        "Désactiver resolve_entities et load_dtd, activer no_network et utiliser defusedxml lorsque c'est possible.",
                    )
    
            # Cookies d'authentification : les attributs Secure et HttpOnly doivent être explicites.
            if method == "set_cookie":
                cookie_key = node.args[0] if node.args else None
                secure = False
                httponly = False
                samesite_none = False
                for keyword in node.keywords:
                    if keyword.arg in {"key", "name"}:
                        cookie_key = keyword.value
                    elif keyword.arg == "secure":
                        secure = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                    elif keyword.arg == "httponly":
                        httponly = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                    elif keyword.arg == "samesite":
                        samesite_none = (
                            isinstance(keyword.value, ast.Constant)
                            and isinstance(keyword.value.value, str)
                            and keyword.value.value.lower() == "none"
                        )
                if isinstance(cookie_key, ast.Constant) and isinstance(cookie_key.value, str):
                    cookie_name = cookie_key.value.lower()
                    sensitive_cookie = any(
                        marker in cookie_name
                        for marker in ("session", "auth", "token", "userid", "user_id", "jwt", "admin", "access", "refresh")
                    )
                elif isinstance(cookie_key, ast.Attribute):
                    sensitive_cookie = cookie_key.attr.upper() in {"SESSION_COOKIE_NAME", "SESSION_COOKIE"}
                elif isinstance(cookie_key, ast.Name):
                    sensitive_cookie = any(
                        marker in cookie_key.id.lower()
                        for marker in ("session", "auth", "token", "jwt", "access", "refresh")
                    )
                else:
                    sensitive_cookie = False
                if sensitive_cookie and samesite_none and not secure:
                    self._flag(
                        node, "COOKIE-002", SEV_MEDIUM,
                        f"Le cookie sensible « {ast.unparse(cookie_key) if cookie_key is not None else 'inconnu'} » utilise SameSite=None sans Secure.",
                        "Définir secure=True lorsque SameSite=None est nécessaire ; sinon préférer SameSite=Lax ou Strict.",
                    )
                if sensitive_cookie and (not secure or not httponly):
                    missing = []
                    if not secure:
                        missing.append("Secure")
                    if not httponly:
                        missing.append("HttpOnly")
                    self._flag(
                        node, "COOKIE-001", SEV_MEDIUM,
                        f"Le cookie sensible « {ast.unparse(cookie_key) if cookie_key is not None else 'inconnu'} » ne définit pas explicitement les attributs {' et '.join(missing)}.",
                        "Définir secure=True et httponly=True pour les cookies d'authentification, puis choisir un SameSite adapté (Lax ou Strict lorsque possible).",
                    )
    
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "save"
                and self._contains_uploaded_file(func.value)
                and node.args
                and self._contains_unsafe_upload_filename(node.args[0])
            ):
                self._flag(
                    node, "UPLOAD-001", SEV_HIGH,
                    "Un fichier téléversé est enregistré avec un nom fourni par l'utilisateur sans assainissement détecté.",
                    "Appliquer werkzeug.utils.secure_filename() au nom, générer si possible un nom de stockage côté serveur et vérifier que le chemin final reste dans le répertoire autorisé.",
                )
    
            if method in SQL_SINKS:
                # DB-API, SQLAlchemy and local wrappers do not all use the same
                # parameter name for their SQL statement argument.
                arg = node.args[0] if node.args else next(
                    (
                        keyword.value for keyword in node.keywords
                        if keyword.arg in {"sql", "query", "statement", "operation", "raw_query"}
                    ),
                    None,
                )
                kind = self._dynamic_sql_kind(arg) if arg is not None else None
                if kind == "f-string":
                    self._flag(
                        node, "SQLI-001", SEV_CRITICAL,
                        "Requête SQL construite avec une f-string : injection SQL possible.",
                        'Utiliser une requête paramétrée : cursor.execute("... WHERE id = %s", (valeur,)).',
                    )
                elif kind == "concaténation/formatage":
                    self._flag(
                        node, "SQLI-002", SEV_CRITICAL,
                        "Requête SQL construite par concaténation/formatage : injection SQL possible.",
                        "Utiliser des paramètres de requête au lieu de concaténer la valeur.",
                    )
    
            if module == "os" and method == "system":
                command = node.args[0] if node.args else None
                # Une chaîne littérale ne peut pas contenir de donnée contrôlée par
                # l'appelant ; conserver l'alerte pour les variables et expressions.
                if not (isinstance(command, ast.Constant) and isinstance(command.value, str)):
                    self._flag(
                        node, "CMD-001", SEV_CRITICAL,
                        "os.system() exécute une commande shell dynamique : risque d'injection de commandes.",
                        "Préférer subprocess.run([...], shell=False) avec une liste d'arguments.",
                    )
    
            if module == "subprocess" and method in {"run", "Popen", "call", "check_call", "check_output"}:
                shell_enabled = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                command = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg == "args"),
                    None,
                )
                # A fixed string cannot carry attacker-controlled shell metacharacters.
                # Keep conservative reporting for variables, expressions and unknown values.
                if shell_enabled and not (
                    isinstance(command, ast.Constant) and isinstance(command.value, str)
                ):
                    self._flag(
                        node, "CMD-002", SEV_HIGH,
                        "subprocess avec shell=True et commande dynamique : injection de commandes possible.",
                        "Garder shell=False et passer les arguments sous forme de liste.",
                    )
    
            if (module == "os" and method == "popen") or (
                module == "asyncio" and method == "create_subprocess_shell"
            ):
                api_name = "os.popen()" if module == "os" else "asyncio.create_subprocess_shell()"
                self._flag(
                    node, "CMD-003", SEV_HIGH,
                    f"{api_name} lance une commande via un shell : risque d'injection de commandes.",
                    "Éviter les API qui invoquent un shell ; préférer subprocess avec une liste d'arguments et shell=False.",
                )
    
    
        def _check_call_output_deserialization(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
            # Reflected XSS: framework response objects generally serve strings as HTML.
            # JSON response helpers are intentionally excluded because their content type is JSON.
            response_sink = (
                (module == "django.http" and method == "HttpResponse")
                or (module == "flask" and method in {"Response", "make_response"})
                or (module in {"starlette.responses", "fastapi.responses"} and method == "HTMLResponse")
                or (
                    module in {"starlette.responses", "fastapi.responses"}
                    and method == "Response"
                    and any(
                        keyword.arg == "media_type"
                        and isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                        and keyword.value.value.lower().startswith("text/html")
                        for keyword in node.keywords
                    )
                )
            )
            if response_sink:
                response_body = node.args[0] if node.args else None
                for keyword in node.keywords:
                    if keyword.arg in {"content", "response"}:
                        response_body = keyword.value
                        break
                response_type = next(
                    (keyword.value for keyword in node.keywords if keyword.arg in {"content_type", "mimetype", "media_type"}),
                    None,
                )
                explicit_non_html = (
                    isinstance(response_type, ast.Constant)
                    and isinstance(response_type.value, str)
                    and (response_type.value.lower().startswith("text/plain")
                         or response_type.value.lower().startswith("application/json"))
                )
                if (
                    response_body is not None
                    and self._contains_unescaped_request_path(response_body)
                    and not explicit_non_html
                ):
                    self._flag(
                        node, "XSS-003", SEV_HIGH,
                        "Une donnée contrôlée par une requête est renvoyée directement dans une réponse susceptible d'être interprétée comme du HTML (XSS réfléchie).",
                        "Échapper le contenu avec html.escape() ou markupsafe.escape(), ou utiliser un template avec échappement automatique ; définir un type de contenu non HTML si la réponse n'est pas destinée à afficher du HTML.",
                    )
    
            if method == "mark_safe":
                self._flag(
                    node, "XSS-001", SEV_HIGH,
                    "mark_safe() désactive l'échappement automatique : XSS possible si le contenu est dynamique.",
                    "Échapper les données ; utiliser format_html() lorsque c'est adapté.",
                )
    
            if method == "Markup" and module in {"markupsafe", "markupsafe._speedups"}:
                self._flag(
                    node, "XSS-001", SEV_HIGH,
                    "Markup() marque le contenu comme HTML sûr et désactive son échappement ; une donnée non fiable peut provoquer une XSS.",
                    "Ne pas envelopper de données non fiables dans Markup(). Utiliser markupsafe.escape() ou laisser l'échappement automatique actif.",
                )
    
            if method == "render_template_string":
                template_arg = node.args[0] if node.args else None
                is_static_template = (
                    isinstance(template_arg, ast.Constant) and isinstance(template_arg.value, str)
                ) or (
                    isinstance(template_arg, ast.Name) and template_arg.id in self.static_template_names
                )
                has_safe_filter = (
                    isinstance(template_arg, ast.Constant)
                    and isinstance(template_arg.value, str)
                    and re.search(r"\|\s*safe\b", template_arg.value) is not None
                )
                if isinstance(template_arg, ast.Name) and template_arg.id in self.static_template_names:
                    has_safe_filter = template_arg.id in self.unsafe_template_names
                if not is_static_template or has_safe_filter:
                    message = (
                        "Filtre |safe dans un modèle : contenu potentiellement non échappé (XSS)."
                        if has_safe_filter else
                        "Modèle de render_template_string() construit dynamiquement : injection de template (SSTI) possible."
                    )
                    self._flag(
                        node, "XSS-002", SEV_HIGH, message,
                        "Utiliser render_template() avec un fichier de template statique ; ne jamais construire le modèle à partir de données non fiables ni désactiver l'échappement.",
                    )
    
            # Jinja2 n'active pas automatiquement l'échappement HTML lorsqu'il
            # est utilisé directement : une configuration explicitement désactivée
            # doit donc être signalée, y compris avec l'environnement sandboxé.
            if module in {"jinja2", "jinja2.environment", "jinja2.sandbox"} and method in {
                "Environment", "SandboxedEnvironment", "NativeEnvironment"
            }:
                autoescape = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "autoescape"),
                    None,
                )
                if isinstance(autoescape, ast.Constant) and autoescape.value is False:
                    self._flag(
                        node, "XSS-010", SEV_MEDIUM,
                        "L'environnement Jinja2 désactive explicitement l'auto-échappement HTML.",
                        "Activer autoescape=True ou utiliser select_autoescape pour les templates HTML/XML.",
                    )
    
            if module == "yaml" and method in {"load", "load_all", "unsafe_load", "unsafe_load_all"}:
                safe_loader_names = {("yaml", "SafeLoader"), ("yaml", "CSafeLoader")}
                is_safe = any(
                    keyword.arg == "Loader"
                    and self._call_target(keyword.value) in safe_loader_names
                    for keyword in node.keywords
                )
                if method in {"unsafe_load", "unsafe_load_all"} or not is_safe:
                    self._flag(
                        node, "DESER-001", SEV_HIGH,
                        "Chargement YAML avec un chargeur non sûr ou sans Loader sûr : un document malveillant peut provoquer une désérialisation dangereuse.",
                        "Utiliser yaml.safe_load() ou yaml.load(..., Loader=yaml.SafeLoader).",
                    )
    
            # tempfile.mktemp() only chooses a name; it does not create the file.
            # Another process can claim the path before the caller opens it.
            if module == "tempfile" and method == "mktemp":
                self._flag(
                    node, "TMP-001", SEV_MEDIUM,
                    "tempfile.mktemp() crée un nom temporaire sans réserver le fichier : une course peut permettre une substitution ou un accès à un fichier inattendu.",
                    "Utiliser tempfile.mkstemp() ou tempfile.NamedTemporaryFile() afin de créer le fichier de manière atomique.",
                )
    
            # Désérialiseurs compatibles pickle : leurs formats peuvent exécuter du
            # code lors du chargement d'un contenu contrôlé par un tiers.
            unsafe_deserializers = {
                "pickle": {"load", "loads"},
                "marshal": {"load", "loads"},
                "dill": {"load", "loads"},
                "cloudpickle": {"load", "loads"},
                "joblib": {"load"},
                "shelve": {"open"},
                # jsonpickle peut reconstruire des objets Python arbitraires ;
                # son décodeur ne doit pas recevoir de données non fiables.
                "jsonpickle": {"decode"},
            }
            if module in unsafe_deserializers and method in unsafe_deserializers[module]:
                api = f"{module}.{method}()"
                self._flag(
                    node, "DESER-002", SEV_HIGH,
                    f"{api} charge un format de sérialisation non sûr : un fichier ou flux malveillant peut provoquer l'exécution de code.",
                    "Ne charger que des données provenant d'une source de confiance ; préférer JSON ou un format de données sans exécution d'objets.",
                )
    
            # PyTorch : weights_only=True limite le chargement aux tenseurs et types
            # autorisés. Sans cette option, le comportement dépend de la version.
            if module == "torch" and method == "load":
                weights_only = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "weights_only"),
                    None,
                )
                if not (isinstance(weights_only, ast.Constant) and weights_only.value is True):
                    self._flag(
                        node, "DESER-002", SEV_HIGH,
                        "torch.load() peut désérialiser des objets Python et exécuter du code lorsque weights_only n'est pas activé explicitement.",
                        "Utiliser torch.load(..., weights_only=True) lorsque le format du modèle le permet et ne charger que des fichiers de confiance.",
                    )
    
            # NumPy autorise le pickle uniquement lorsque allow_pickle=True est activé.
            if module == "numpy" and method == "load":
                allow_pickle = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "allow_pickle"),
                    None,
                )
                if isinstance(allow_pickle, ast.Constant) and allow_pickle.value is True:
                    self._flag(
                        node, "DESER-002", SEV_HIGH,
                        "numpy.load(..., allow_pickle=True) active le chargement d'objets pickle non sûrs.",
                        "Utiliser allow_pickle=False et ne charger que des tableaux provenant de sources de confiance.",
                    )
    
            for kw in node.keywords:
                if (
                    kw.arg and SECRET_NAMES.fullmatch(kw.arg)
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and len(kw.value.value) >= 4
                    and not re.match(r"https?://", kw.value.value)
                ):
                    self._flag(
                        node, "SEC-001", SEV_CRITICAL,
                        f"Secret codé en dur dans l'argument « {kw.arg} ».",
                        "Déplacer le secret dans une variable d'environnement.",
                    )
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._flag(
                        node, "TLS-001", SEV_HIGH,
                        "verify=False désactive la vérification du certificat TLS.",
                        "Garder verify=True et configurer correctement les certificats si nécessaire.",
                    )
                is_config_update = (
                    isinstance(func, ast.Attribute)
                    and func.attr == "update"
                    and isinstance(func.value, ast.Attribute)
                    and func.value.attr == "config"
                )
                if (
                    kw.arg in {"debug", "DEBUG"}
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    and (method == "run" or is_config_update)
                ):
                    self._flag(
                        node, "CFG-001", SEV_MEDIUM,
                        "Le mode debug est explicitement activé ; cela peut exposer des informations sensibles si cette configuration est utilisée en production.",
                        "Désactiver DEBUG dans les paramètres de production et vérifier la configuration effective au déploiement.",
                    )
    
            # ssl._create_unverified_context disables certificate and hostname checks.
            if module == "ssl" and method == "_create_unverified_context":
                self._flag(
                    node, "TLS-002", SEV_HIGH,
                    "Création d'un contexte SSL sans vérification des certificats : l'identité du serveur distant n'est pas authentifiée.",
                    "Utiliser ssl.create_default_context() et conserver la vérification des certificats et des noms d'hôte.",
                )
    
            if module is None and isinstance(func, ast.Name) and method in {"eval", "exec"}:
                self._flag(
                    node, "EVAL-001" if method == "eval" else "EVAL-002", SEV_HIGH,
                    f"Utilisation de {method}() : exécution de code potentiellement arbitraire.",
                    "Supprimer eval/exec ; utiliser ast.literal_eval() pour les données simples.",
                )
