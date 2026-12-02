"""Masquage des mots de passe / secrets dans les logs — compatible Airflow 2 et 3.

Deux mécanismes complémentaires :

1. ``register_secret(valeur)`` : enregistre la valeur auprès du SecretsMasker d'Airflow
   (masquage par VALEUR). À appeler UNE fois, à la source (là où le secret est lu :
   Vault, config, constructeur du client...). Dans Airflow 3, l'enregistrement est aussi
   propagé au superviseur de la tâche, ce qui est nécessaire pour les logs de tâche.

2. ``install_log_redaction()`` : filet de sécurité par MOTIF (regex) sur les records
   logging stdlib, pour ce qui n'a pas été enregistré (URL user:pass@host, password=...,
   Bearer ...). Indépendant de la version d'Airflow et de ``log_config.py``.
"""

from __future__ import annotations

import logging
import re
from typing import Any

# --------------------------------------------------------------------------- #
# 1. Masquage par valeur : import de mask_secret selon la version d'Airflow
# --------------------------------------------------------------------------- #
try:  # Airflow 3.1.7+ / 3.2+
    from airflow.sdk.log import mask_secret as _mask_secret
except ImportError:
    try:  # Airflow 3.0 / 3.1
        from airflow.sdk.execution_time.secrets_masker import mask_secret as _mask_secret
    except ImportError:
        try:  # Airflow 2.x
            from airflow.utils.log.secrets_masker import mask_secret as _mask_secret
        except ImportError:  # hors Airflow (tests unitaires, scripts)

            def _mask_secret(secret: Any, name: str | None = None) -> None:  # type: ignore[misc]
                return None


def register_secret(value: Any) -> None:
    """Enregistre un secret (str, dict, liste...) pour qu'il soit masqué dans les logs.

    NB : on ne passe volontairement PAS ``name`` : avec un nom, Airflow ne masque que
    si ce nom figure dans la liste des noms sensibles. Les valeurs de moins de 5
    caractères ne sont jamais masquées (``[logging] min_length_masked_secret``).
    """
    if value:
        _mask_secret(value)


# --------------------------------------------------------------------------- #
# 2. Masquage par motif sur les records stdlib
# --------------------------------------------------------------------------- #
_MASK = "***"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # https://user:motdepasse@host
    (re.compile(r"(://[^:/\s@]+:)([^@\s]+)(@)"), rf"\1{_MASK}\3"),
    # password=xxx, "password": "xxx", token: xxx, api_key='xxx', authorization=...
    (
        re.compile(
            r"""(?ix)
            (["']?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)["']?
             \s*[=:]\s*)
            ((?:(?:Bearer|Basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;&"'}]+))
            """
        ),
        rf"\1{_MASK}",
    ),
    # Bearer / Basic xxx
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]+"), rf"\1 {_MASK}"),
)


def redact_text(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


_INSTALLED_ATTR = "_secret_redaction_installed"


def install_log_redaction() -> None:
    """Installe (une seule fois par process) une LogRecordFactory qui nettoie les messages."""
    if getattr(logging, _INSTALLED_ATTR, False):
        return

    previous_factory = logging.getLogRecordFactory()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous_factory(*args, **kwargs)
        try:
            message = record.getMessage()
            cleaned = redact_text(message)
            if cleaned != message:
                record.msg = cleaned
                record.args = None
        except Exception:  # un filtre de log ne doit jamais casser l'application
            pass
        return record

    logging.setLogRecordFactory(factory)
    setattr(logging, _INSTALLED_ATTR, True)
