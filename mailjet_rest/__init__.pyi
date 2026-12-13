from mailjet_rest import (
    builders as builders,
    client as client,
    config as config,
    endpoint as endpoint,
    errors as errors,
    routes as routes,
    testing as testing,
    types as types,
    utils as utils,
    webhooks as webhooks,
)
from mailjet_rest._httpx_compat import HAS_HTTPX2 as HAS_HTTPX2
from mailjet_rest.client import AsyncClient as AsyncClient, Client as Client, Config as Config
from mailjet_rest.endpoint import AsyncEndpoint as AsyncEndpoint, Endpoint as Endpoint
from mailjet_rest.errors import (
    ActionDeniedError as ActionDeniedError,
    ApiError as ApiError,
    ApiRateLimitError as ApiRateLimitError,
    AuthorizationError as AuthorizationError,
    CriticalApiError as CriticalApiError,
    DoesNotExistError as DoesNotExistError,
    MailjetApiError as MailjetApiError,
    MailjetAuthError as MailjetAuthError,
    MailjetNetworkError as MailjetNetworkError,
    TimeoutError as TimeoutError,
    ValidationError as ValidationError,
)
from mailjet_rest.testing import (
    MockEndpoint as MockEndpoint,
    MockMailjetClient as MockMailjetClient,
    MockResponse as MockResponse,
)
from mailjet_rest.utils.version import get_version as get_version
from mailjet_rest.webhooks import (
    MAX_WEBHOOK_PAYLOAD_BYTES as MAX_WEBHOOK_PAYLOAD_BYTES,
    WebhookEvent as WebhookEvent,
    WebhookEventPayload as WebhookEventPayload,
    WebhookVerificationError as WebhookVerificationError,
    parse_webhook_batch as parse_webhook_batch,
    parse_webhook_event as parse_webhook_event,
    verify_webhook_payload as verify_webhook_payload,
    verify_webhook_signature as verify_webhook_signature,
)

__version__: str

__all__ = [
    "HAS_HTTPX2",
    "MAX_WEBHOOK_PAYLOAD_BYTES",
    "ActionDeniedError",
    "ApiError",
    "ApiRateLimitError",
    "AsyncClient",
    "AsyncEndpoint",
    "AuthorizationError",
    "Client",
    "Config",
    "CriticalApiError",
    "DoesNotExistError",
    "Endpoint",
    "MailjetApiError",
    "MailjetAuthError",
    "MailjetNetworkError",
    "MockEndpoint",
    "MockMailjetClient",
    "MockResponse",
    "TimeoutError",
    "ValidationError",
    "WebhookEvent",
    "WebhookEventPayload",
    "WebhookVerificationError",
    "get_version",
    "parse_webhook_batch",
    "parse_webhook_event",
    "verify_webhook_payload",
    "verify_webhook_signature",
]
