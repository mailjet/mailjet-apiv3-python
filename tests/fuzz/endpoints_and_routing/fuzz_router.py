import gc
import sys

import atheris


# Instrument all internal modules
with atheris.instrument_imports(include=["mailjet_rest"]):
    from mailjet_rest.client import Client
    from mailjet_rest.config import Config
    from mailjet_rest.endpoint import Endpoint
    from mailjet_rest.utils.guardrails import SecurityGuard


_client = Client(auth=("test", "test"), version="v3", max_retries=0)
_exec_count = 0


def fuzz_config(fdp: atheris.FuzzedDataProvider) -> None:
    """Target 1: Config Validation."""
    try:
        Config(
            api_url=fdp.ConsumeUnicodeNoSurrogates(30),
            version=fdp.ConsumeUnicodeNoSurrogates(5),
            user_agent=fdp.ConsumeUnicodeNoSurrogates(20),
            timeout=fdp.ConsumeInt(100) if fdp.ConsumeBool() else fdp.ConsumeUnicodeNoSurrogates(10),
        )
    except (ValueError, TypeError):
        # Expected validation rejection on malformed fuzzed Config inputs.
        pass


def fuzz_routing(fdp: atheris.FuzzedDataProvider) -> None:
    """Target 2: URL Routing and Path Traversal Prevention."""
    name = fdp.ConsumeUnicodeNoSurrogates(20)
    id_val = fdp.ConsumeUnicodeNoSurrogates(10) if fdp.ConsumeBool() else None
    action_id = fdp.ConsumeUnicodeNoSurrogates(10) if fdp.ConsumeBool() else None

    class DummyConfig:
        version = "v3"
        api_url = "https://api.mailjet.com/"

    class DummyClient:
        config = DummyConfig()

    try:
        ep = Endpoint(DummyClient(), name)  # type: ignore[arg-type]

        # Actually trigger the new O(1) routing engine!
        # This forces the fuzzer through ROUTE_MAP and SecurityGuard validations.
        url = ep._build_url(id_val=id_val, action_id=action_id)
        assert isinstance(url, str)

    except (ValueError, TypeError, KeyError):
        # KeyError: Expected when fuzzed 'name' isn't in ROUTE_MAP
        # ValueError: Expected from SecurityGuard (e.g., path traversal blocks)
        pass


def fuzz_telemetry_and_difflib(fdp: atheris.FuzzedDataProvider) -> None:
    """Target 3: Telemetry Extraction and Difflib Typo Fallback."""
    global _exec_count
    _exec_count += 1
    if _exec_count % 2000 == 0:
        _client._endpoint_cache.clear()
        gc.collect()

    # Fuzz difflib resilience
    try:
        getattr(_client, fdp.ConsumeUnicodeNoSurrogates(30))
    except AttributeError:
        # Expected validation/fuzzing error; ignore so the fuzzer can continue.  # noqa: S110
        pass

    # Fuzz telemetry extractor with lists and dicts
    num_keys = fdp.ConsumeIntInRange(1, 10)
    chaotic_dict = {fdp.ConsumeUnicodeNoSurrogates(10): fdp.ConsumeUnicodeNoSurrogates(20) for _ in range(num_keys)}

    payload = [chaotic_dict] if fdp.ConsumeBool() else chaotic_dict
    Client._extract_telemetry(payload, None)


def fuzz_guardrails(fdp: atheris.FuzzedDataProvider) -> None:
    """Target 4: SecurityGuard Sanitization."""
    dangerous_string = fdp.ConsumeUnicodeNoSurrogates(50)
    SecurityGuard.sanitize_log_trace(dangerous_string)


def TestOneInput(data: bytes) -> None:
    """Main Router: Dynamically choose target based on input bytes."""
    if len(data) < 5:
        return

    fdp = atheris.FuzzedDataProvider(data)
    target = fdp.ConsumeIntInRange(0, 3)

    if target == 0:
        fuzz_config(fdp)
    elif target == 1:
        fuzz_routing(fdp)
    elif target == 2:
        fuzz_telemetry_and_difflib(fdp)
    else:
        fuzz_guardrails(fdp)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
