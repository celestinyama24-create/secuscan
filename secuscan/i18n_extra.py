"""Spanish and German translations for SecuScan.

The core scanner and rule identifiers remain language-independent.
"""
import re


CATALOG_TRANSLATIONS = {
    "es": {
        "cli.no_findings": "Las reglas actuales de SecuScan no han detectado hallazgos.",
        "cli.fix": "Corrección recomendada",
        "cli.total": "Total: {count} hallazgo(s) — {summary}",
        "cli.history_empty": "No hay análisis registrados en: {directory}",
        "cli.history_title": "Historial de SecuScan — {count} análisis",
        "cli.finding_count": "{count} hallazgo(s)",
        "cli.history_directory": "Directorio: {directory}",
        "cli.history_target": "Objetivo: {target}",
        "cli.history_error": "Error del historial: {error}",
        "cli.history_saved": "Análisis guardado en el historial (ID: {scan_id}).",
        "cli.history_save_error": "No se pudo guardar el análisis: {error}",
        "cli.history_load_error": "No se pudo cargar el análisis del historial: {error}",
        "cli.path_not_found": "Ruta no encontrada: {path}",
        "cli.path_unsupported": "Ruta no compatible: {path}",
        "cli.baseline_error": "Error de línea base: {error}",
        "cli.dependencies_no_files": "ADVERTENCIA: no se encontraron archivos de dependencias compatibles; no se realizó la auditoría de dependencias.",
        "cli.dependencies_unavailable": "ADVERTENCIA: pip-audit no está instalado; las dependencias NO se auditaron. Instálelo con pip install '.[security]' y vuelva a ejecutar --dependencies.",
        "cli.dependencies_error": "Error al auditar dependencias: {error}",
        "report.title": "SecuScan — Informe de seguridad",
        "report.subtitle": "Informe de análisis estático • Generado: {date}",
        "report.target": "Objetivo",
        "report.version": "Versión de SecuScan",
        "report.schema_version": "Versión del esquema del informe",
        "report.client": "Cliente",
        "report.engagement": "Referencia del encargo",
        "report.summary": "Resumen",
        "report.indicator": "Métrica",
        "report.result": "Resultado",
        "report.total_findings": "Hallazgos totales",
        "report.risk_level": "Nivel de riesgo",
        "report.findings": "Hallazgos",
        "report.none": "No se han detectado hallazgos.",
        "report.file_line": "Archivo / línea",
        "report.description": "Descripción",
        "report.recommendation": "Medida correctiva recomendada",
        "severity.critique": "crítica",
        "severity.haute": "alta",
        "severity.moyenne": "media",
        "severity.faible": "baja",
        "severity.info": "info",
        "risk.none": "ninguno",
        "web.subtitle": "Panel de seguridad · consulta local de solo lectura",
        "web.back": "← Volver al historial",
        "web.detail_title": "Detalles del análisis",
        "web.target": "Objetivo",
        "web.date": "Fecha",
        "web.identifier": "ID del análisis",
        "web.version": "Versión",
        "web.findings_detected": "Hallazgos detectados",
        "web.max_risk": "Nivel máximo de riesgo",
        "web.security_findings": "Hallazgos de seguridad",
        "web.location": "Ubicación",
        "web.recommendation": "Medida correctiva recomendada",
        "web.unknown_rule": "Regla desconocida",
        "web.unspecified": "sin especificar",
        "web.no_findings": "No se han detectado hallazgos",
        "web.no_findings_detail": "Este análisis no contiene vulnerabilidades notificadas.",
        "web.scans_recorded": "Análisis que coinciden con los filtros",
        "web.findings_last_scans": "Hallazgos en los últimos 20 análisis",
        "web.trend_title": "Evolución de hallazgos · últimos 10 análisis",
        "web.trend_description": "Hallazgos por análisis, del más antiguo al más reciente. No es una puntuación de seguridad.",
        "web.high_risk_scans": "Análisis con riesgo crítico o alto",
        "web.history_title": "Historial de análisis",
        "web.col_date": "Fecha",
        "web.col_target": "Objetivo",
        "web.col_risk": "Riesgo",
        "web.col_findings": "Hallazgos",
        "web.col_report": "Informe",
        "web.view": "Ver →",
        "web.no_scans": "No hay análisis registrados",
        "web.first_scan": "Ejecute su primer análisis con el comando SecuScan. El informe aparecerá aquí.",
        "web.footer": "SecuScan · Los informes permanecen en este equipo.",
        "web.language": "Idioma",
        "web.search": "Buscar objetivo",
        "web.search_placeholder": "Introduzca una ruta de proyecto…",
        "web.filter_risk": "Nivel de riesgo",
        "web.risk_all": "Todos los niveles",
        "web.apply_filters": "Aplicar",
        "web.clear_filters": "Limpiar",
        "web.export_csv": "Exportar CSV",
        "web.results_count": "{count} resultado(s)",
        "web.no_filter_results": "Ningún análisis coincide con estos filtros.",
        "web.pagination": "Páginas del historial",
        "web.previous": "Anterior",
        "web.next": "Siguiente",
        "web.page_status": "Página {page} de {pages} · {count} análisis",
        "web.risk.none": "ninguno",
        "web.risk.critique": "crítico",
        "web.risk.haute": "alto",
        "web.risk.moyenne": "medio",
        "web.risk.faible": "bajo",
        "web.risk.info": "info",
    },
    "de": {
        "cli.no_findings": "Die aktuellen SecuScan-Regeln haben keine Befunde erkannt.",
        "cli.fix": "Empfohlene Behebung",
        "cli.total": "Gesamt: {count} Befund(e) — {summary}",
        "cli.history_empty": "Keine Scans gespeichert unter: {directory}",
        "cli.history_title": "SecuScan-Verlauf — {count} Scan(s)",
        "cli.finding_count": "{count} Befund(e)",
        "cli.history_directory": "Verzeichnis: {directory}",
        "cli.history_target": "Ziel: {target}",
        "cli.history_error": "Verlaufsfehler: {error}",
        "cli.history_saved": "Scan im Verlauf gespeichert (ID: {scan_id}).",
        "cli.history_save_error": "Scan-Verlauf konnte nicht gespeichert werden: {error}",
        "cli.history_load_error": "Scan aus dem Verlauf konnte nicht geladen werden: {error}",
        "cli.path_not_found": "Pfad nicht gefunden: {path}",
        "cli.path_unsupported": "Nicht unterstützter Pfad: {path}",
        "cli.baseline_error": "Baseline-Fehler: {error}",
        "cli.dependencies_no_files": "WARNUNG: Keine unterstützten Abhängigkeitsdateien gefunden; es wurde kein Abhängigkeitsaudit durchgeführt.",
        "cli.dependencies_unavailable": "WARNUNG: pip-audit ist nicht installiert; Abhängigkeiten wurden NICHT geprüft. Installieren Sie es mit pip install '.[security]' und führen Sie --dependencies erneut aus.",
        "cli.dependencies_error": "Fehler beim Abhängigkeitsaudit: {error}",
        "report.title": "SecuScan — Sicherheitsbericht",
        "report.subtitle": "Statischer Analysebericht • Erstellt: {date}",
        "report.target": "Ziel",
        "report.version": "SecuScan-Version",
        "report.schema_version": "Berichtsschema-Version",
        "report.client": "Kunde",
        "report.engagement": "Auftragsreferenz",
        "report.summary": "Zusammenfassung",
        "report.indicator": "Kennzahl",
        "report.result": "Ergebnis",
        "report.total_findings": "Befunde insgesamt",
        "report.risk_level": "Risikostufe",
        "report.findings": "Befunde",
        "report.none": "Es wurden keine Befunde erkannt.",
        "report.file_line": "Datei / Zeile",
        "report.description": "Beschreibung",
        "report.recommendation": "Empfohlene Abhilfe",
        "severity.critique": "kritisch",
        "severity.haute": "hoch",
        "severity.moyenne": "mittel",
        "severity.faible": "niedrig",
        "severity.info": "Info",
        "risk.none": "keine",
        "web.subtitle": "Sicherheitsdashboard · lokale Nur-Lese-Ansicht",
        "web.back": "← Zurück zum Scan-Verlauf",
        "web.detail_title": "Scan-Details",
        "web.target": "Ziel",
        "web.date": "Datum",
        "web.identifier": "Scan-ID",
        "web.version": "Version",
        "web.findings_detected": "Erkannte Befunde",
        "web.max_risk": "Höchste Risikostufe",
        "web.security_findings": "Sicherheitsbefunde",
        "web.location": "Fundstelle",
        "web.recommendation": "Empfohlene Abhilfe",
        "web.unknown_rule": "Unbekannte Regel",
        "web.unspecified": "nicht angegeben",
        "web.no_findings": "Keine Befunde erkannt",
        "web.no_findings_detail": "Dieser Scan enthält keine gemeldeten Schwachstellen.",
        "web.scans_recorded": "Scans passend zu den Filtern",
        "web.findings_last_scans": "Befunde in den letzten 20 Scans",
        "web.trend_title": "Befundentwicklung · letzte 10 Scans",
        "web.trend_description": "Befunde pro Scan, vom ältesten zum neuesten. Dies ist kein Sicherheitswert.",
        "web.high_risk_scans": "Scans mit kritischem oder hohem Risiko",
        "web.history_title": "Scan-Verlauf",
        "web.col_date": "Datum",
        "web.col_target": "Ziel",
        "web.col_risk": "Risiko",
        "web.col_findings": "Befunde",
        "web.col_report": "Bericht",
        "web.view": "Anzeigen →",
        "web.no_scans": "Keine Scans gespeichert",
        "web.first_scan": "Starten Sie Ihren ersten Scan mit dem SecuScan-Befehl. Der Bericht erscheint hier.",
        "web.footer": "SecuScan · Berichte bleiben auf diesem Computer.",
        "web.language": "Sprache",
        "web.search": "Ziel suchen",
        "web.search_placeholder": "Projektpfad eingeben…",
        "web.filter_risk": "Risikostufe",
        "web.risk_all": "Alle Risikostufen",
        "web.apply_filters": "Anwenden",
        "web.clear_filters": "Zurücksetzen",
        "web.export_csv": "CSV exportieren",
        "web.results_count": "{count} Ergebnis(se)",
        "web.no_filter_results": "Keine Scans entsprechen diesen Filtern.",
        "web.pagination": "Seiten des Scan-Verlaufs",
        "web.previous": "Zurück",
        "web.next": "Weiter",
        "web.page_status": "Seite {page} von {pages} · {count} Scans",
        "web.risk.none": "keines",
        "web.risk.critique": "kritisch",
        "web.risk.haute": "hoch",
        "web.risk.moyenne": "mittel",
        "web.risk.faible": "niedrig",
        "web.risk.info": "Info",
    },
}

RULE_TRANSLATIONS = {
    "es": {
        "SQLI-001": ("Consulta SQL construida con una f-string; podría ser posible una inyección SQL.", "Use consultas parametrizadas; nunca inserte valores no confiables directamente en SQL."),
        "SQLI-002": ("Consulta SQL construida mediante concatenación o formato; podría ser posible una inyección SQL.", "Pase los valores como parámetros de consulta en lugar de concatenarlos."),
        "SEC-001": ("Se ha detectado un secreto codificado directamente en el código.", "Guarde el secreto en una variable de entorno o en un gestor de secretos."),
        "SEC-002": ("Las credenciales de la base de datos están incluidas en una URL.", "Elimine las credenciales de la URL codificada y cárguelas desde una variable de entorno o un gestor de secretos."),
        "CMD-001": ("os.system() ejecuta un comando de shell y puede permitir la inyección de comandos.", "Prefiera subprocess.run([...], shell=False) con una lista de argumentos."),
        "CMD-002": ("Se llama a subprocess con shell=True; podría ser posible una inyección de comandos.", "Mantenga shell=False y pase los argumentos como una lista."),
        "CMD-003": ("Se utiliza una API que ejecuta comandos de shell; podría ser posible una inyección de comandos.", "Evite las API que invocan un shell; prefiera subprocess con una lista de argumentos y shell=False."),
        "XSS-001": ("mark_safe() desactiva el escape automático; el contenido dinámico puede causar XSS.", "Escape los datos no confiables; use format_html() cuando corresponda."),
        "XSS-002": ("Se pasa una plantilla dinámica o insegura a render_template_string(); podría haber inyección de plantillas del lado del servidor o XSS.", "Use render_template() con un archivo de plantilla estático y mantenga activado el escape automático."),
        "XSS-010": ("El filtro de plantilla |safe desactiva el escape; podría producirse XSS.", "Elimine |safe salvo que el contenido sea HTML confiable y haya sido validado de forma segura."),
        "DESER-001": ("Se usa yaml.load() sin un cargador seguro; un YAML malicioso podría ejecutar código.", "Use yaml.safe_load()."),
        "DESER-002": ("Se usa pickle.loads() con datos no confiables; podría ejecutarse código arbitrario.", "Prefiera JSON para los datos entrantes y reserve pickle únicamente para datos confiables."),
        "PATH-001": ("Una ruta de archivo depende de datos de una solicitud web; podría producirse una traversal de rutas.", "Resuelva la ruta y compruebe que permanece dentro de un directorio permitido antes de leer o escribir."),
        "SSRF-001": ("Se pasa una URL controlada por la solicitud a un cliente HTTP; podría accederse a servicios internos o no previstos.", "Use una lista permitida de hosts, valide esquemas y direcciones resueltas, bloquee rangos restringidos y valide las redirecciones."),
        "REDIR-001": ("El destino de una redirección depende de datos de la solicitud; podría producirse una redirección externa no confiable.", "Permita solo rutas relativas o destinos incluidos en una lista explícita de hosts permitidos."),
        "XXE-001": ("Las entidades XML externas de SAX están habilitadas; un XML no confiable podría acceder a recursos locales o realizar solicitudes externas.", "Desactive las entidades externas y use un analizador reforzado como defusedxml."),
        "CSRF-001": ("Esta vista de Django está exenta de las comprobaciones CSRF; verifique que otra protección cubra cada solicitud que modifica el estado.", "Evite csrf_exempt cuando sea posible. En caso contrario, aplique autenticación y protección CSRF adecuadas o un mecanismo de token apropiado."),
        "COOKIE-001": ("A una cookie sensible le faltan atributos de seguridad explícitos.", "Configure secure=True y httponly=True para las cookies de autenticación y elija una política SameSite adecuada."),
        "UPLOAD-001": ("Se guarda un archivo cargado con un nombre proporcionado por el usuario sin detectar una sanitización.", "Use secure_filename(), genere nombres de almacenamiento en el servidor y mantenga la ruta final dentro del directorio permitido."),
        "UPLOAD-002": ("Una condición de validación confía en el tipo MIME declarado por el cliente, que no demuestra el formato real del archivo.", "Verifique el contenido independientemente del MIME del cliente, aplique una lista permitida y almacene las cargas fuera del directorio público."),
        "UPLOAD-003": ("No se encontró un límite Flask MAX_CONTENT_LENGTH en los archivos Python analizados para esta carga.", "Establezca app.config['MAX_CONTENT_LENGTH'] en un valor positivo y aplique también un límite en el servidor o proxy."),
        "TLS-001": ("verify=False desactiva la verificación de certificados TLS.", "Mantenga verify=True y configure correctamente los certificados de confianza cuando sea necesario."),
        "CFG-001": ("El modo de depuración está activado explícitamente y puede exponer información sensible en producción.", "Desactive DEBUG en producción y verifique la configuración efectiva del despliegue."),
        "EVAL-001": ("eval() puede ejecutar código arbitrario.", "Elimine eval(); use ast.literal_eval() para datos literales sencillos."),
        "EVAL-002": ("exec() puede ejecutar código arbitrario.", "Elimine exec() y use una alternativa explícita y restringida."),
        "PARSE-001": ("No se pudo analizar el archivo debido a un error de sintaxis o codificación.", "Corrija el problema de sintaxis o codificación y vuelva a ejecutar el análisis."),
        "SCAN-IO-001": ("No se pudo leer ni analizar el archivo Python.", "Compruebe los permisos del archivo y vuelva a ejecutar el análisis."),
        "DEP-001": ("Una dependencia tiene una vulnerabilidad de seguridad conocida.", "Actualice a una versión corregida cuando esté disponible y verifique la compatibilidad antes del despliegue."),
    },
    "de": {
        "SQLI-001": ("Die SQL-Abfrage wird mit einem f-String erstellt; eine SQL-Injection ist möglicherweise möglich.", "Verwenden Sie parametrisierte Abfragen und fügen Sie niemals nicht vertrauenswürdige Werte direkt in SQL ein."),
        "SQLI-002": ("Die SQL-Abfrage wird durch Verkettung oder Formatierung erstellt; eine SQL-Injection ist möglicherweise möglich.", "Übergeben Sie Werte als Abfrageparameter, statt sie zu verketten."),
        "SEC-001": ("Ein fest im Quellcode hinterlegtes Geheimnis wurde erkannt.", "Speichern Sie das Geheimnis in einer Umgebungsvariable oder einem dedizierten Secret-Manager."),
        "SEC-002": ("Datenbankzugangsdaten sind in einer Datenbank-URL eingebettet.", "Entfernen Sie Zugangsdaten aus der fest codierten URL und laden Sie sie aus einer Umgebungsvariable oder einem Secret-Manager."),
        "CMD-001": ("os.system() führt einen Shell-Befehl aus und kann Command Injection ermöglichen.", "Bevorzugen Sie subprocess.run([...], shell=False) mit einer Argumentliste."),
        "CMD-002": ("subprocess wird mit shell=True aufgerufen; Command Injection ist möglicherweise möglich.", "Verwenden Sie shell=False und übergeben Sie Argumente als Liste."),
        "CMD-003": ("Eine API zur Shell-Befehlsausführung wird verwendet; Command Injection ist möglicherweise möglich.", "Vermeiden Sie APIs, die eine Shell aufrufen; bevorzugen Sie subprocess mit Argumentliste und shell=False."),
        "XSS-001": ("mark_safe() deaktiviert das automatische Escaping; dynamische Inhalte können XSS verursachen.", "Escapen Sie nicht vertrauenswürdige Daten; verwenden Sie bei Bedarf format_html()."),
        "XSS-002": ("Eine dynamische oder unsichere Vorlage wird an render_template_string() übergeben; serverseitige Template-Injection oder XSS ist möglich.", "Verwenden Sie render_template() mit einer statischen Vorlagendatei und aktiviertem automatischem Escaping."),
        "XSS-010": ("Der Template-Filter |safe deaktiviert das Escaping; XSS ist möglicherweise möglich.", "Entfernen Sie |safe, sofern der Inhalt nicht vertrauenswürdiges, sicher validiertes HTML ist."),
        "DESER-001": ("yaml.load() wird ohne sicheren Loader verwendet; bösartiges YAML könnte Code ausführen.", "Verwenden Sie yaml.safe_load()."),
        "DESER-002": ("pickle.loads() wird mit nicht vertrauenswürdigen Daten verwendet; beliebige Codeausführung ist möglich.", "Bevorzugen Sie JSON für eingehende Daten und verwenden Sie pickle nur für vertrauenswürdige Daten."),
        "PATH-001": ("Ein Dateipfad hängt von Webanfrage-Daten ab; Path Traversal ist möglicherweise möglich.", "Lösen Sie den Pfad auf und prüfen Sie vor dem Lesen oder Schreiben, dass er innerhalb eines ausdrücklich erlaubten Verzeichnisses bleibt."),
        "SSRF-001": ("Eine anfragegesteuerte URL wird an einen HTTP-Client übergeben; Zugriff auf interne oder unbeabsichtigte Dienste ist möglich.", "Erlauben Sie nur freigegebene Zielhosts, validieren Sie Schema und aufgelöste Adressen, sperren Sie eingeschränkte Bereiche und prüfen Sie Weiterleitungen."),
        "REDIR-001": ("Das Weiterleitungsziel hängt von Anfrage-Daten ab; eine nicht vertrauenswürdige externe Weiterleitung ist möglich.", "Erlauben Sie nur relative Pfade oder Ziele auf einer ausdrücklich festgelegten Host-Allowlist."),
        "XXE-001": ("Externe SAX-XML-Entitäten sind aktiviert; nicht vertrauenswürdiges XML kann auf lokale Ressourcen zugreifen oder externe Anfragen auslösen.", "Deaktivieren Sie externe Entitäten und verwenden Sie einen gehärteten Parser wie defusedxml."),
        "CSRF-001": ("Diese Django-Ansicht ist von CSRF-Prüfungen ausgenommen; prüfen Sie, ob ein alternativer Schutz jede zustandsändernde Anfrage abdeckt.", "Vermeiden Sie csrf_exempt, wenn möglich. Andernfalls setzen Sie geeignete Authentifizierung und CSRF-Schutz oder einen passenden Token-Mechanismus ein."),
        "COOKIE-001": ("Bei einem sensiblen Cookie fehlen ausdrücklich gesetzte Sicherheitsattribute.", "Setzen Sie für Authentifizierungs-Cookies secure=True und httponly=True und wählen Sie eine geeignete SameSite-Richtlinie."),
        "UPLOAD-001": ("Eine hochgeladene Datei wird mit einem vom Benutzer angegebenen Dateinamen ohne erkannte Bereinigung gespeichert.", "Verwenden Sie secure_filename(), erzeugen Sie möglichst serverseitige Speichernamen und halten Sie den endgültigen Pfad im erlaubten Verzeichnis."),
        "UPLOAD-002": ("Eine Validierungsbedingung vertraut dem vom Client angegebenen MIME-Typ, der das tatsächliche Dateiformat nicht belegt.", "Prüfen Sie den Dateiinhalt unabhängig vom Client-MIME-Typ, verwenden Sie eine Allowlist und speichern Sie Uploads außerhalb des öffentlichen Verzeichnisses."),
        "UPLOAD-003": ("In den analysierten Python-Dateien wurde für diesen Upload kein Flask-MAX_CONTENT_LENGTH-Limit gefunden.", "Setzen Sie app.config['MAX_CONTENT_LENGTH'] auf einen positiven Wert und erzwingen Sie zusätzlich ein Größenlimit auf Server- oder Proxy-Ebene."),
        "TLS-001": ("verify=False deaktiviert die Prüfung von TLS-Zertifikaten.", "Behalten Sie verify=True bei und konfigurieren Sie bei Bedarf vertrauenswürdige Zertifikate korrekt."),
        "CFG-001": ("Der Debug-Modus ist ausdrücklich aktiviert und kann in Produktion vertrauliche Informationen offenlegen.", "Deaktivieren Sie DEBUG in der Produktion und prüfen Sie die tatsächlich wirksame Deployment-Konfiguration."),
        "EVAL-001": ("eval() kann beliebigen Code ausführen.", "Entfernen Sie eval(); verwenden Sie ast.literal_eval() für einfache Literaldaten."),
        "EVAL-002": ("exec() kann beliebigen Code ausführen.", "Entfernen Sie exec() und verwenden Sie eine eingeschränkte, explizite Alternative."),
        "PARSE-001": ("Die Datei konnte wegen eines Syntax- oder Kodierungsfehlers nicht analysiert werden.", "Beheben Sie den Syntax- oder Kodierungsfehler und starten Sie den Scan erneut."),
        "SCAN-IO-001": ("Die Python-Datei konnte nicht gelesen und daher nicht analysiert werden.", "Prüfen Sie die Dateiberechtigungen und starten Sie den Scan erneut."),
        "DEP-001": ("Eine Abhängigkeit weist eine bekannte Sicherheitslücke auf.", "Aktualisieren Sie nach Möglichkeit auf eine korrigierte Version und prüfen Sie vor dem Deployment die Kompatibilität."),
    },
}


def install(namespace):
    namespace["SUPPORTED_LANGUAGES"] = ("en", "fr", "es", "de")
    for locale, entries in CATALOG_TRANSLATIONS.items():
        namespace["CATALOGS"][locale] = entries

    original_localize = namespace["localize_finding"]

    def localize_finding(finding, language=None):
        locale = namespace["normalize_language"](language)
        if locale not in RULE_TRANSLATIONS:
            return original_localize(finding, locale)
        item = original_localize(finding, "en")
        rule = str(item.get("rule", ""))
        original = str(item.get("message_source", item.get("message", "")))
        message, fix = RULE_TRANSLATIONS[locale].get(
            rule, (item.get("message", ""), item.get("fix", ""))
        )
        if rule == "SEC-001":
            match = re.search(r"«\s*([^»]+?)\s*»", original)
            if match:
                name = match.group(1)
                message = (
                    f"Se detectó un secreto codificado en el código: {name}."
                    if locale == "es" else f"Fest codiertes Geheimnis im Quellcode erkannt: {name}."
                )
        elif rule == "CMD-003":
            match = re.match(r"([\w.]+)", original)
            if match:
                message = (
                    f"{match.group(1)} ejecuta un comando de shell; podría permitir inyección de comandos."
                    if locale == "es" else f"{match.group(1)} führt einen Shell-Befehl aus; Command Injection ist möglicherweise möglich."
                )
        elif rule == "COOKIE-001":
            match = re.search(r"cookie sensible «\s*([^»]+)\s*»", original, re.IGNORECASE)
            if match:
                name = match.group(1)
                message = (
                    f"La cookie sensible «{name}» no tiene atributos de seguridad explícitos."
                    if locale == "es" else f"Dem sensiblen Cookie «{name}» fehlen ausdrücklich gesetzte Sicherheitsattribute."
                )
        if rule == "DEP-001":
            message = original
        item["message"] = message
        item["fix"] = fix
        return item

    namespace["localize_finding"] = localize_finding
