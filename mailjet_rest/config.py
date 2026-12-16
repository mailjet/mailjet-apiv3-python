"""Configuration settings for the Mailjet SDK."""

import ssl
from dataclasses import dataclass, fields
from typing import ClassVar

from mailjet_rest._version import __version__
from mailjet_rest.types import _DEFAULT_TIMEOUT, ApiVersion, AutoIdempotencyMode, TimeoutType, VerifyConfig
from mailjet_rest.utils.guardrails import SecurityGuard


_VALID_IDEMPOTENCY_MODES: frozenset[str] = frozenset({"fingerprint", "uuid4", "off"})


@dataclass(slots=True, kw_only=True)
class Config:
    """Configuration settings for interacting with the Mailjet API.

    Attributes:
        ALLOWED_ROOT_DOMAIN (ClassVar[str]): The permitted root domain to prevent SSRF.
        version (str): The API version to use (e.g., 'v3', 'v3.1', 'v1').
        api_url (str): The base URL for the Mailjet API.
        user_agent (str): Custom User-Agent prefix or full default SDK User-Agent string.
        timeout (TimeoutType): Request timeout in seconds.
        dry_run (bool): Intercept mutating calls without performing network requests.
        enable_security_audit (bool): Enable runtime PEP 578 security audit event emission.
        verify (bool | str | Path): TLS verification setting or path to a custom CA bundle.
        auto_idempotency_mode (AutoIdempotencyMode): Strategy for auto-populating Idempotency-Key.
        pool_connections (int): Number of urllib3 connection pools to cache per Client.
        pool_maxsize (int): Maximum number of persistent connections saved per pool.
        warn_unclosed (bool): Emit ResourceWarning on garbage collection if session was not closed.
        max_retries (int): Maximum retry attempts for transient connection and HTTP errors.
        trust_env (bool): Honor environment proxy/NETRC/CA variables when creating HTTP sessions.
        ssl_context (ssl.SSLContext | None): Optional custom SSLContext for outbound TLS connections.
    """

    ALLOWED_ROOT_DOMAIN: ClassVar[str] = "mailjet.com"
    MAX_RETRIES_LIMIT: ClassVar[int] = 20
    DEFAULT_USER_AGENT: ClassVar[str] = f"mailjet-apiv3-python/v{__version__}"

    version: ApiVersion = "v3"
    api_url: str = "https://api.mailjet.com/"
    user_agent: str = DEFAULT_USER_AGENT
    timeout: TimeoutType = _DEFAULT_TIMEOUT
    dry_run: bool = False
    enable_security_audit: bool = False
    verify: VerifyConfig = True
    auto_idempotency_mode: AutoIdempotencyMode = "fingerprint"
    pool_connections: int = 100
    pool_maxsize: int = 100
    warn_unclosed: bool = False
    max_retries: int = 3
    trust_env: bool = False
    ssl_context: ssl.SSLContext | None = None

    @staticmethod
    def _validate_bool_flag(name: str, value: object) -> None:
        if not isinstance(value, bool):
            msg = f"{name} must be a bool, got {type(value).__name__}."
            raise TypeError(msg)

    @staticmethod
    def _validate_int_min(name: str, value: int, minimum: int, maximum: int | None = None) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            msg = f"{name} must be an integer >= {minimum}, got {value!r}."
            raise ValueError(msg)
        if maximum is not None and value > maximum:
            msg = f"{name} must be an integer <= {maximum}, got {value!r}."
            raise ValueError(msg)

    def __post_init__(self) -> None:
        """Validate configuration for secure transport and resource limits (OWASP Input Validation)."""
        # Ensure trailing slash for API pathing consistency
        if not self.api_url.endswith("/"):
            self.api_url += "/"

        # 1. Validate the URL (Guardrail now naturally handles localhost for CI/CD!)
        SecurityGuard.validate_config_url(self.api_url, allowed_root_domain=self.ALLOWED_ROOT_DOMAIN)

        # 2. Validate the timeouts securely (Guardrail handles both scalars and tuples natively)
        self.timeout = SecurityGuard.validate_timeout(self.timeout)

        # 3. Validate TLS verification mode / custom CA bundle path (CWE-295)
        self.verify = SecurityGuard.resolve_tls_verify(self.verify)

        # 4. Validate auto-idempotency strategy
        if self.auto_idempotency_mode not in _VALID_IDEMPOTENCY_MODES:
            msg = f"Invalid auto_idempotency_mode {self.auto_idempotency_mode!r}; expected one of {sorted(_VALID_IDEMPOTENCY_MODES)}."
            raise ValueError(msg)

        # 5. Validate connection pool bounds, retry budget, and warning flags
        self._validate_int_min("pool_connections", self.pool_connections, 1)
        self._validate_int_min("pool_maxsize", self.pool_maxsize, 1)
        self._validate_int_min("max_retries", self.max_retries, 0, self.MAX_RETRIES_LIMIT)
        self._validate_bool_flag("dry_run", self.dry_run)
        self._validate_bool_flag("enable_security_audit", self.enable_security_audit)
        self._validate_bool_flag("warn_unclosed", self.warn_unclosed)
        self._validate_bool_flag("trust_env", self.trust_env)

        # 6. Validate user_agent against CRLF / header injection; normalize None/blank to DEFAULT_USER_AGENT
        raw_ua: object = self.user_agent
        if raw_ua is None:
            self.user_agent = self.DEFAULT_USER_AGENT
        elif not isinstance(raw_ua, str):
            msg = f"user_agent must be a str or None, got {type(raw_ua).__name__}."
            raise TypeError(msg)
        else:
            if "\r" in raw_ua or "\n" in raw_ua:
                msg = "Security Violation: CRLF injection detected in 'user_agent'."
                raise ValueError(msg)
            stripped_ua = raw_ua.strip()
            if stripped_ua:
                SecurityGuard.sanitize_headers({"User-Agent": stripped_ua})
                self.user_agent = stripped_ua
            else:
                self.user_agent = self.DEFAULT_USER_AGENT

        # 7. Validate optional custom SSLContext
        if self.ssl_context is not None:
            SecurityGuard.validate_ssl_context(self.ssl_context)

    @property
    def effective_user_agent(self) -> str:
        """Full User-Agent header value, idempotently prefixing any custom ``user_agent``.

        Returns:
            str: Effective User-Agent header string.
        """
        if (
            not self.user_agent
            or self.user_agent == self.DEFAULT_USER_AGENT
            or self.user_agent.endswith(f" {self.DEFAULT_USER_AGENT}")
        ):
            return self.user_agent or self.DEFAULT_USER_AGENT
        return f"{self.user_agent} {self.DEFAULT_USER_AGENT}"

    def __repr__(self) -> str:
        """Return a redacted representation safe for logs and tracebacks.

        Returns:
            str: Redacted Config representation.
        """
        parts: list[str] = []
        for field in fields(self):
            val = getattr(self, field.name)
            if field.name == "auth" or any(
                tok in field.name.lower() for tok in ("secret", "password", "token", "key", "passwd", "pwd", "proxy")
            ):
                parts.append(f"{field.name}='***'")
            else:
                parts.append(f"{field.name}={val!r}")
        return f"{self.__class__.__name__}({', '.join(parts)})"
