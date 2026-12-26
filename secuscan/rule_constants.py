"""Constantes partagées par les règles d'analyse statique."""

import re

SEV_INFO = "info"
SEV_LOW = "faible"
SEV_MEDIUM = "moyenne"
SEV_HIGH = "haute"
SEV_CRITICAL = "critique"

SQL_SINKS = {
    "execute", "executemany", "executescript", "exec_driver_sql",
    "raw", "extra", "query_db", "execute_query", "run_query",
}

SECRET_NAMES = re.compile(
    r"^(password|passwd|admin_password|admin_secret|db_password|database_password|secret|secret_key|secret_cookie_key|cookie_secret|csrf_secret|oauth_secret|client_secret|jwt_secret|"
    r"api[_-]?key|apikey|access_key|aws_secret_access_key|secret_access_key|"
    r"access_token|auth_token|refresh_token|bearer_token|private[_-]?key|"
    r"signing_key|encryption_key|session_key)$",
    re.IGNORECASE,
)
