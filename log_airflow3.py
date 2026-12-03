"""Module d'offuscation des mots de passe et secrets dans les logs pour Airflow 3.

Ce module est autonome et ne nécessite aucune modification d'un ``log_config.py``
existant (utilisé par Airflow 2).

Dans Airflow 3 (Task SDK / AIP-72), les tâches s'exécutent dans un sous-processus
isolé dont les logs passent par ``airflow.sdk.log.configure_logging()`` (pipeline
``structlog`` + pont ``logging`` stdlib), ignorant souvent ``logging_config_class``.

Ce module intercepte les logs à trois niveaux :
1. Un processeur ``structlog`` injecté dans la chaîne de processeurs active.
2. Un ``logging.Filter`` stdlib qui masque le message final formaté ainsi que les
   structures passées en arguments (notamment ``logger.info(...)`` et
   ``Done. Returned value was: %s`` émis par ``PythonOperator`` / ``@task``).
3. Un hook idempotent sur ``airflow.sdk.log.configure_logging`` (et
   ``reset_logging``) afin de ré-appliquer automatiquement le filtrage après
   l'initialisation du Task SDK.

Activation recommandée dans Airflow 3 (sans toucher à ``log_config.py``) :
- Via un fichier ``.pth`` dans ``site-packages`` (ex. ``airflow3_log_masker.pth``) :
      import airflow3_log_masker; airflow3_log_masker.install()
- Ou via ``sitecustomize.py`` dans le ``PYTHONPATH`` des workers/tâches :
      import airflow3_log_masker; airflow3_log_masker.install()
- Ou via ``airflow_local_settings.py`` / ``AIRFLOW__LOGGING__LOGGING_CONFIG_CLASS``
  pour les composants core (scheduler, api-server, worker).
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Iterable, Mapping
from typing import Any

MASK = "***"

# Clés considérées comme sensibles dans les dicts / kwargs structlog / JSON.
SENSITIVE_KEY_PATTERN = re.compile(
    r"(?:^|[_\-\.\s])("
    r"pass(?:word|wd|phrase)?|pwd|"
    r"secret(?:[_\-]?key)?|"
    r"api[_\-]?key|apikey|"
    r"access[_\-]?(?:key|token)|"
    r"refresh[_\-]?token|id[_\-]?token|auth[_\-]?token|"
    r"token|bearer|"
    r"private[_\-]?key|client[_\-]?secret|"
    r"authorization|credential(?:s)?|conn[_\-]?str|connection[_\-]?string"
    r")(?:$|[_\-\.\s])",
    re.IGNORECASE,
)

# Clés exclues par défaut du masquage (ex: workspace, workspace_token, ws-secret).
DEFAULT_EXCLUDED_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:^|[_\-\.\s])workspace(?:$|[_\-\.\s])"),
    re.compile(r"(?i)^ws-"),
)

# Valeurs exclues par défaut du masquage (ex: "workspace", "ws-prod-123").
DEFAULT_EXCLUDED_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^workspace$"),
    re.compile(r"(?i)^ws-"),
)

# Clés techniques structlog à ne jamais masquer entièrement par leur nom.
_STRUCTLOG_RESERVED_KEYS = frozenset(
    {"event", "timestamp", "level", "logger", "chan", "loc", "filename", "lineno"}
)

# Motifs regex clé/valeur sensibles avec prise en charge des exclusions de clés/valeurs.
# Format : (regex_compilée, mode) où mode vaut :
#   - "quoted_kv" : règle 5a (group 1 = clé+sep, group 2 = quote)
#   - "any_kv"    : règle 5b (group 1 = clé+sep, valeur non quotée / set / liste)
#   - "plain_kv"  : règles 6 & 7 (group 1 = clé+sep, remplacement = group(1) + mask)
_KEY_VALUE_REGEX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # 5a. Paires clé/valeur JSON ou repr() dict Python avec valeur entre guillemets :
    #     'password': 'xxx', "api_key": "xxx", 'db_password': "a, b}"
    (
        re.compile(
            r"(?i)(['\"][^'\"]*(?:"
            r"pass(?:word|wd|phrase)?|pwd|secret|api[_\-]?key|apikey|"
            r"access[_\-]?(?:key|token)|refresh[_\-]?token|auth[_\-]?token|"
            r"token|private[_\-]?key|client[_\-]?secret|authorization|credential"
            r")[^'\"]*['\"]\s*:\s*)(['\"])(?:\\.|(?!\2).)*\2(?=\s*(?:[,}\]\)]|$))"
        ),
        "quoted_kv",
    ),
    # 5b. Paires clé/valeur JSON ou repr() dict Python avec set, liste, tuple,
    #     valeur non quotée ou guillemets mal formés :
    #     'db_password': {'xxx'}, 'db_password': ['xxx'], 'db_password': ''xxx"
    (
        re.compile(
            r"(?i)(['\"][^'\"]*(?:"
            r"pass(?:word|wd|phrase)?|pwd|secret|api[_\-]?key|apikey|"
            r"access[_\-]?(?:key|token)|refresh[_\-]?token|auth[_\-]?token|"
            r"token|private[_\-]?key|client[_\-]?secret|authorization|credential"
            r")[^'\"]*['\"]\s*:\s*)"
            r"(?!\s)(?!(?:None|null|True|False|true|false)\b|['\"]?\*\*\*['\"]?(?:\s*(?:[,}\]\)]|$)))"
            r"(?:\{[^{}]*\}|\[[^\[\]]*\]|\([^()]*\)|[^,}\]\r\n]+)"
        ),
        "any_kv",
    ),
    # 6. Paires clé=valeur ou clé:valeur en texte brut / query string / logs :
    #    password=xxx, api_key="xxx", token: xxx
    (
        re.compile(
            r"(?i)(\b[A-Za-z0-9_.\-]*(?:"
            r"pass(?:word|wd|phrase)?|pwd|secret|api[_\-]?key|apikey|"
            r"access[_\-]?(?:key|token)|refresh[_\-]?token|auth[_\-]?token|"
            r"private[_\-]?key|client[_\-]?secret|token"
            r")[A-Za-z0-9_.\-]*\s*[:=]\s*)"
            r"(?:\{[^{}]*\}|(['\"])(?:\\.|(?!\2).)*\2|([^\s,;\]\}\)'\"&]+))"
        ),
        "plain_kv",
    ),
    # 7. Mot-clé sensible suivi d'un espace et d'une valeur (sans = ni :) :
    #    "ceci est un password dfsgdfgdfgdfgdf", "token abc12345"
    (
        re.compile(
            r"(?i)(\b(?:"
            r"pass(?:word|wd|phrase)?|pwd|secret|api[_\-]?key|apikey|"
            r"access[_\-]?(?:key|token)|refresh[_\-]?token|auth[_\-]?token|"
            r"private[_\-]?key|client[_\-]?secret|token"
            r")\s+)"
            r"(?![:=])"
            r"(?!(?:is|are|was|were|for|to|in|of|from|with|not|empty|missing|"
            r"invalid|valid|expired|changed|updated|reset|required|set|found|"
            r"est|sont|pour|de|du|des|dans|avec|sans|vide|invalide|valide|"
            r"expir[eé]|requis|trouv[eé]|manquant|d[eé]fini)\b)"
            r"(?:\{[^{}]*\}|(['\"])(?:\\.|(?!\2).)*\2|([^\s,;\]\}\)'\"&]+))"
        ),
        "plain_kv",
    ),
)

# Motifs regex avec vérification d'exclusion sur la valeur capturée (URI, Authorization, Bearer).
# Format : (regex_compilée, mode)
_VALUE_REGEX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # 2. URI avec identifiants : scheme://user:password@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+\-.]*://[^/\s:@]+:)([^@\s'\"`]+)(@)"),
        "uri",
    ),
    # 3. En-têtes HTTP Authorization: Bearer / Basic / Token
    (
        re.compile(
            r"(?i)(authorization\s*[:=]\s*(?:['\"])?(?:bearer|basic|token)\s+)([^\s'\",;}\]]+)"
        ),
        "prefix_val",
    ),
    # 4. Jetons Bearer isolés (ex. "Bearer eyJ...")
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
        "prefix_val",
    ),
)

# Motifs regex statiques (blocs PEM, tokens GitLab préfixés).
DEFAULT_REGEX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # 1. Blocs de clés privées PEM
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        f"-----BEGIN PRIVATE KEY-----\n{MASK}\n-----END PRIVATE KEY-----",
    ),
    # 2. Tokens GitLab officiels préfixés (PAT, Deploy, Runner, CI Job, OAuth,
    #    Pipeline Trigger, Feed, Incoming Mail, K8s Agent, SCIM, Workspace, routables)
    (
        re.compile(
            r"\b(?:glpat|gldt|glrt|glrtr|gljsrt|glcbt|gloas|glptt|glft|glimt|glagent|glsoat|glwt)"
            r"-[A-Za-z0-9_\-\.]{15,}[A-Za-z0-9_\-]"
        ),
        MASK,
    ),
    # 3. Ancien format de GitLab Runner Registration Token (GR1348941...)
    (
        re.compile(r"\bGR1348941[A-Za-z0-9_\-]{20,}\b"),
        MASK,
    ),
)

_RETURNED_VALUE_PREFIX_RE = re.compile(
    r"^(Done\.\s*Returned value was\s*:\s*)(.*)$", re.DOTALL
)


class SecretObfuscator:
    """Moteur d'offuscation des secrets (regex + valeurs exactes + récursion)."""

    def __init__(
        self,
        patterns: Iterable[tuple[re.Pattern[str], str]] | None = None,
        mask: str = MASK,
        min_secret_length: int = 5,
        mask_entire_return_value: bool = False,
        excluded_key_patterns: Iterable[str | re.Pattern[str]] | None = None,
        excluded_value_patterns: Iterable[str | re.Pattern[str]] | None = None,
    ) -> None:
        self.mask = mask
        self.min_secret_length = min_secret_length
        self.mask_entire_return_value = mask_entire_return_value
        self._patterns: list[tuple[re.Pattern[str], str]] = list(
            patterns if patterns is not None else DEFAULT_REGEX_PATTERNS
        )
        self._excluded_key_patterns: list[re.Pattern[str]] = [
            re.compile(p) if isinstance(p, str) else p
            for p in (
                excluded_key_patterns
                if excluded_key_patterns is not None
                else DEFAULT_EXCLUDED_KEY_PATTERNS
            )
        ]
        self._excluded_value_patterns: list[re.Pattern[str]] = [
            re.compile(p) if isinstance(p, str) else p
            for p in (
                excluded_value_patterns
                if excluded_value_patterns is not None
                else DEFAULT_EXCLUDED_VALUE_PATTERNS
            )
        ]
        self._exact_secrets: set[str] = set()
        self._exact_pattern: re.Pattern[str] | None = None
        self._lock = threading.RLock()

    def add_pattern(self, pattern: str | re.Pattern[str], replacement: str | None = None) -> None:
        """Ajoute un motif regex personnalisé."""
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        repl = replacement if replacement is not None else self.mask
        with self._lock:
            self._patterns.append((compiled, repl))

    def add_excluded_key_pattern(self, pattern: str | re.Pattern[str]) -> None:
        """Exclut du masquage les clés correspondant au motif regex."""
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        with self._lock:
            self._excluded_key_patterns.append(compiled)

    def add_excluded_value_pattern(self, pattern: str | re.Pattern[str]) -> None:
        """Exclut du masquage les valeurs correspondant au motif regex."""
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        with self._lock:
            self._excluded_value_patterns.append(compiled)

    def is_excluded_key(self, key: Any) -> bool:
        if not isinstance(key, str) or not key:
            return False
        with self._lock:
            patterns = tuple(self._excluded_key_patterns)
        return any(p.search(key) for p in patterns)

    def is_excluded_value(self, value: Any) -> bool:
        if not isinstance(value, str) or not value:
            return False
        with self._lock:
            patterns = tuple(self._excluded_value_patterns)
        return any(p.search(value) for p in patterns)

    def register_secret(self, value: Any) -> None:
        """Enregistre une valeur exacte à masquer partout dans les logs."""
        if not value:
            return
        if isinstance(value, str):
            if len(value) < self.min_secret_length:
                return
            with self._lock:
                if value not in self._exact_secrets:
                    self._exact_secrets.add(value)
                    self._rebuild_exact_pattern()
        elif isinstance(value, Mapping):
            for v in value.values():
                self.register_secret(v)
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                self.register_secret(item)

    def _rebuild_exact_pattern(self) -> None:
        if not self._exact_secrets:
            self._exact_pattern = None
            return
        # Trier du plus long au plus court pour éviter les masquages partiels
        escaped = sorted((re.escape(s) for s in self._exact_secrets), key=len, reverse=True)
        self._exact_pattern = re.compile("|".join(escaped))

    @staticmethod
    def is_sensitive_key(key: Any) -> bool:
        if not isinstance(key, str):
            return False
        if key in _STRUCTLOG_RESERVED_KEYS:
            return False
        return bool(SENSITIVE_KEY_PATTERN.search(key))

    def _replace_value_match(self, match: re.Match[str], mode: str) -> str:
        val = match.group(2)
        if self.is_excluded_value(val):
            return match.group(0)
        if mode == "uri":
            return f"{match.group(1)}{self.mask}{match.group(3)}"
        return f"{match.group(1)}{self.mask}"

    def _replace_kv_match(self, match: re.Match[str], mode: str) -> str:
        prefix = match.group(1)
        raw_key = prefix.rstrip(" \t\r\n:=").strip("'\"")
        raw_val = match.group(0)[len(prefix) :].strip()
        unquoted_val = raw_val.strip("'\"")
        # Gère aussi les valeurs uniques encapsulées dans {}, [] ou () (ex: {'ws-123'})
        unwrapped_val = (
            raw_val.strip(" \t\r\n'\"{}[]()") if "," not in raw_val else unquoted_val
        )

        if (
            self.is_excluded_key(raw_key)
            or self.is_excluded_value(unquoted_val)
            or self.is_excluded_value(unwrapped_val)
        ):
            return match.group(0)

        if mode == "quoted_kv":
            quote = match.group(2)
            return f"{prefix}{quote}{self.mask}{quote}"
        if mode == "any_kv":
            return f"{prefix}'{self.mask}'"
        return f"{prefix}{self.mask}"

    def mask_string(self, text: str) -> str:
        """Offusque les secrets connus et les motifs sensibles dans une chaîne."""
        if not text:
            return text

        if self.mask_entire_return_value:
            match = _RETURNED_VALUE_PREFIX_RE.match(text)
            if match:
                return f"{match.group(1)}{self.mask}"

        result = text
        with self._lock:
            exact_pat = self._exact_pattern
            patterns = tuple(self._patterns)

        if exact_pat is not None:
            result = exact_pat.sub(self.mask, result)

        for regex, repl in patterns:
            result = regex.sub(repl, result)

        for regex, mode in _VALUE_REGEX_RULES:
            result = regex.sub(lambda m, md=mode: self._replace_value_match(m, md), result)

        for regex, mode in _KEY_VALUE_REGEX_RULES:
            result = regex.sub(lambda m, md=mode: self._replace_kv_match(m, md), result)

        return result

    def redact(self, value: Any, *, key_hint: str | None = None, _depth: int = 0) -> Any:
        """Offusque récursivement une valeur (str, dict, list, tuple, set)."""
        if _depth > 10:
            return value

        if key_hint is not None and self.is_excluded_key(key_hint):
            return value

        if key_hint is not None and self.is_sensitive_key(key_hint):
            if value is None or value == "":
                return value
            if isinstance(value, str) and self.is_excluded_value(value):
                return value
            if isinstance(value, (list, tuple, set)):
                if value and all(
                    isinstance(item, str) and self.is_excluded_value(item)
                    for item in value
                ):
                    return value
            return self.mask

        if isinstance(value, str):
            return self.mask_string(value)

        if isinstance(value, Mapping):
            redacted_dict: dict[Any, Any] = {}
            for k, v in value.items():
                redacted_dict[k] = self.redact(
                    v,
                    key_hint=k if isinstance(k, str) else None,
                    _depth=_depth + 1,
                )
            return redacted_dict

        if isinstance(value, list):
            return [self.redact(item, _depth=_depth + 1) for item in value]

        if isinstance(value, tuple):
            return tuple(self.redact(item, _depth=_depth + 1) for item in value)

        if isinstance(value, set):
            return {self.redact(item, _depth=_depth + 1) for item in value}

        return value


def _parse_env_patterns(env_var: str) -> list[re.Pattern[str]]:
    raw = os.getenv(env_var, "").strip()
    if not raw:
        return []
    return [re.compile(p.strip()) for p in raw.split(",") if p.strip()]


# Instance globale par défaut (configurable via variables d'environnement)
_DEFAULT_MASK_ENTIRE_RETURN = os.getenv(
    "AIRFLOW3_MASK_ENTIRE_RETURN_VALUE", "false"
).lower() in ("1", "true", "yes")

default_obfuscator = SecretObfuscator(
    mask_entire_return_value=_DEFAULT_MASK_ENTIRE_RETURN,
    excluded_key_patterns=(
        *DEFAULT_EXCLUDED_KEY_PATTERNS,
        *_parse_env_patterns("AIRFLOW3_MASK_EXCLUDED_KEYS"),
    ),
    excluded_value_patterns=(
        *DEFAULT_EXCLUDED_VALUE_PATTERNS,
        *_parse_env_patterns("AIRFLOW3_MASK_EXCLUDED_VALUES"),
    ),
)


def mask_secret(value: Any, name: str | None = None) -> None:
    """Enregistre un secret dans cet obfuscateur ET dans le SecretsMasker natif Airflow 3."""
    default_obfuscator.register_secret(value)

    # Relais vers le SecretsMasker natif d'Airflow 3 (Task SDK ou core) si disponible
    for module_path in (
        "airflow.sdk.execution_time.secrets_masker",
        "airflow.sdk.log",
        "airflow.utils.log.secrets_masker",
    ):
        try:
            mod = __import__(module_path, fromlist=["mask_secret"])
            native_fn = getattr(mod, "mask_secret", None)
            if callable(native_fn):
                native_fn(value, name)
                break
        except Exception:
            continue


class StdlibSecretMaskingFilter(logging.Filter):
    """Filtre ``logging.Filter`` pour Airflow 3 (``logger.info`` et ``Done. Returned value was``).

    Gère correctement :
    - ``logger.info("password=%s", "secret")`` (formatage avant regex pour ne jamais casser ``%s``)
    - ``self.log.info("Done. Returned value was: %s", return_value)`` (dicts, listes, chaînes, objets)
    - Les attributs supplémentaires (``extra=...``) attachés au ``LogRecord``.
    """

    def __init__(self, obfuscator: SecretObfuscator | None = None) -> None:
        super().__init__()
        self.obfuscator = obfuscator or default_obfuscator

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, "_airflow3_masked", False):
            return True
        try:
            # 1. Offusquer d'abord les structures (dict/list/tuple) dans msg / args
            #    sans muter les objets originaux de l'appelant.
            if isinstance(record.msg, (Mapping, list, tuple, set)):
                record.msg = self.obfuscator.redact(record.msg)

            if record.args:
                if isinstance(record.args, Mapping):
                    record.args = self.obfuscator.redact(record.args)
                elif isinstance(record.args, tuple):
                    record.args = tuple(
                        self.obfuscator.redact(a)
                        if isinstance(a, (str, Mapping, list, tuple, set))
                        else a
                        for a in record.args
                    )

            # 2. Formater le message complet (ex: "password=%s" + ("secret",) ou
            #    "Done. Returned value was: %s" + (obj,)) puis appliquer les regex.
            formatted = record.getMessage()
            masked = self.obfuscator.mask_string(formatted)
            if masked != formatted:
                record.msg = masked
                record.args = None

            # 3. Masquer un éventuel texte d'exception déjà formaté
            if record.exc_text:
                record.exc_text = self.obfuscator.mask_string(record.exc_text)

            # 4. Masquer les attributs extra personnalisés sur le LogRecord
            for key in list(record.__dict__.keys()):
                if key in _STDLIB_LOGRECORD_ATTRS:
                    continue
                val = record.__dict__[key]
                record.__dict__[key] = self.obfuscator.redact(val, key_hint=key)

            record._airflow3_masked = True  # type: ignore[attr-defined]
        except Exception:
            # Un filtre de log ne doit jamais faire planter l'exécution d'une tâche
            pass
        return True


_STDLIB_LOGRECORD_ATTRS = frozenset(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys()
) | {"message", "asctime"}


def make_structlog_processor(obfuscator: SecretObfuscator | None = None):
    """Construit un processeur ``structlog`` qui offusque ``event_dict``."""
    obf = obfuscator or default_obfuscator

    def _airflow3_secret_mask_processor(
        logger: Any, method_name: str, event_dict: dict[str, Any]
    ) -> dict[str, Any]:
        for key in list(event_dict.keys()):
            event_dict[key] = obf.redact(event_dict[key], key_hint=key)
        return event_dict

    _airflow3_secret_mask_processor._is_airflow3_secret_masker = True  # type: ignore[attr-defined]
    return _airflow3_secret_mask_processor


def _attach_stdlib_filter(obfuscator: SecretObfuscator) -> None:
    """Attache le filtre stdlib sur le logger root et tous ses handlers existants."""
    root = logging.getLogger()

    def _has_filter(target: logging.Filterer) -> bool:
        return any(isinstance(f, StdlibSecretMaskingFilter) for f in target.filters)

    flt = StdlibSecretMaskingFilter(obfuscator)
    if not _has_filter(root):
        root.addFilter(flt)

    for handler in root.handlers:
        if not _has_filter(handler):
            handler.addFilter(flt)

    # Attacher aussi aux handlers des loggers déjà créés (ex: airflow.task)
    for logger_obj in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(logger_obj, logging.Logger):
            for handler in logger_obj.handlers:
                if not _has_filter(handler):
                    handler.addFilter(flt)


def _inject_structlog_processor(obfuscator: SecretObfuscator) -> None:
    """Injecte le processeur d'offuscation dans la configuration ``structlog`` active."""
    try:
        import structlog
    except ImportError:
        return

    cfg = structlog.get_config()
    processors = list(cfg.get("processors") or [])

    # Éviter les doublons
    if any(getattr(p, "_is_airflow3_secret_masker", False) for p in processors):
        return

    mask_proc = make_structlog_processor(obfuscator)

    # Insérer juste avant le dernier processeur (qui est le renderer : JSONRenderer,
    # ConsoleRenderer, ProcessorFormatter.wrap_for_formatter, etc.)
    if processors:
        processors.insert(len(processors) - 1, mask_proc)
    else:
        processors.append(mask_proc)

    structlog.configure(processors=processors)


def _patch_stdlib_logger_handle(obfuscator: SecretObfuscator) -> None:
    """Enveloppe ``logging.Logger.handle`` pour intercepter 100% des loggers stdlib.

    Indispensable dans Airflow 3 : ``self.log`` dans ``PythonOperator`` (qui émet
    ``Done. Returned value was: %s``) est un logger enfant (``airflow.task...``)
    dont les handlers peuvent être recréés dynamiquement par le Task SDK.
    En interceptant ``Logger.handle``, tout ``LogRecord`` est offusqué avant
    d'atteindre le moindre handler ou pont ``structlog``.
    """
    orig_handle = logging.Logger.handle
    if getattr(orig_handle, "_airflow3_masker_wrapped", False):
        return

    flt = StdlibSecretMaskingFilter(obfuscator)

    def _masked_handle(self: logging.Logger, record: logging.LogRecord) -> None:
        flt.filter(record)
        orig_handle(self, record)

    _masked_handle._airflow3_masker_wrapped = True  # type: ignore[attr-defined]
    logging.Logger.handle = _masked_handle  # type: ignore[method-assign]


def _patch_structlog_configure(obfuscator: SecretObfuscator) -> None:
    """Enveloppe ``structlog.configure`` pour injecter le processeur à chaque reconfigure.

    Même si ``task_runner.py`` a déjà importé ``configure_logging`` par valeur
    (``from airflow.sdk.log import configure_logging``), tout appel interne à
    ``structlog.configure(processors=...)`` inclura automatiquement notre processeur.
    """
    try:
        import structlog
    except ImportError:
        return

    orig_configure = structlog.configure
    if getattr(orig_configure, "_airflow3_masker_wrapped", False):
        return

    def _wrapped_configure(*args: Any, **kwargs: Any) -> Any:
        processors = kwargs.get("processors")
        if processors is not None:
            proc_list = list(processors)
            if not any(getattr(p, "_is_airflow3_secret_masker", False) for p in proc_list):
                mask_proc = make_structlog_processor(obfuscator)
                if proc_list:
                    proc_list.insert(len(proc_list) - 1, mask_proc)
                else:
                    proc_list.append(mask_proc)
            kwargs["processors"] = proc_list
        return orig_configure(*args, **kwargs)

    _wrapped_configure._airflow3_masker_wrapped = True  # type: ignore[attr-defined]
    structlog.configure = _wrapped_configure  # type: ignore[assignment]


def _patch_airflow3_sdk_logging(obfuscator: SecretObfuscator) -> None:
    """Enveloppe ``airflow.sdk.log.configure_logging`` pour survivre au boot du Task SDK."""
    try:
        import airflow.sdk.log as sdk_log  # type: ignore[import-not-found]
    except ImportError:
        return

    for fn_name in ("configure_logging", "reset_logging"):
        original = getattr(sdk_log, fn_name, None)
        if not callable(original) or getattr(original, "_airflow3_masker_wrapped", False):
            continue

        def _make_wrapper(orig_fn):
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                result = orig_fn(*args, **kwargs)
                _inject_structlog_processor(obfuscator)
                _attach_stdlib_filter(obfuscator)
                return result

            _wrapped._airflow3_masker_wrapped = True  # type: ignore[attr-defined]
            _wrapped.__name__ = getattr(orig_fn, "__name__", fn_name)
            _wrapped.__doc__ = getattr(orig_fn, "__doc__", None)
            return _wrapped

        setattr(sdk_log, fn_name, _make_wrapper(original))


_INSTALL_LOCK = threading.Lock()
_INSTALLED = False


def install(
    *,
    extra_patterns: Iterable[tuple[str | re.Pattern[str], str | None]] | None = None,
    excluded_key_patterns: Iterable[str | re.Pattern[str]] | None = None,
    excluded_value_patterns: Iterable[str | re.Pattern[str]] | None = None,
    mask_entire_return_value: bool | None = None,
) -> SecretObfuscator:
    """Active l'offuscation des logs pour Airflow 3 (idempotent).

    Peut être appelé au démarrage de Python (``sitecustomize.py`` / fichier ``.pth``),
    dans ``airflow_local_settings.py`` ou directement dans un DAG.
    Ne modifie ni n'importe aucun ``log_config.py`` existant.
    """
    global _INSTALLED

    with _INSTALL_LOCK:
        if mask_entire_return_value is not None:
            default_obfuscator.mask_entire_return_value = mask_entire_return_value

        if extra_patterns:
            for pat, repl in extra_patterns:
                default_obfuscator.add_pattern(pat, repl)

        if excluded_key_patterns:
            for pat in excluded_key_patterns:
                default_obfuscator.add_excluded_key_pattern(pat)

        if excluded_value_patterns:
            for pat in excluded_value_patterns:
                default_obfuscator.add_excluded_value_pattern(pat)

        _patch_stdlib_logger_handle(default_obfuscator)
        _patch_structlog_configure(default_obfuscator)
        _patch_airflow3_sdk_logging(default_obfuscator)
        _inject_structlog_processor(default_obfuscator)
        _attach_stdlib_filter(default_obfuscator)
        _INSTALLED = True

    return default_obfuscator
