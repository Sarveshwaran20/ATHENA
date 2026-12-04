from __future__ import annotations

import logging
import os
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from typing import Any, Callable, Generic, TypeVar

from django.conf import settings
from django.utils.module_loading import import_string

from .interfaces import AIDetectorProtocol, HoneypotProtocol, LLMGuardProtocol
from .schemas import (
    AIDetectorInput,
    AIDetectorOutput,
    HoneypotInput,
    HoneypotOutput,
    LLMGuardInput,
    LLMGuardOutput,
)

logger = logging.getLogger(__name__)

T = TypeVar('T')

ENV_AI_DETECTOR_PATH = 'GUARD_AI_DETECTOR_PATH'
ENV_LLM_PATH = 'GUARD_LLM_PATH'
ENV_HONEYPOT_PATH = 'GUARD_HONEYPOT_PATH'
ENV_ADAPTER_TIMEOUT = 'GUARD_ADAPTER_TIMEOUT_SECONDS'


@dataclass(frozen=True)
class AdapterCallResult(Generic[T]):
    """Outcome wrapper ensuring missing/failing/slow adapters fail safe."""

    ok: bool
    result: T | None
    fallback_used: bool
    status: str  # 'ok' | 'unconfigured' | 'load_error' | 'timeout' | 'runtime_error' | 'invalid_output'
    error: str | None = None
    adapter_path: str = ''


def get_adapter_timeout() -> float:
    raw = os.environ.get(ENV_ADAPTER_TIMEOUT) or getattr(
        settings, 'GUARD_ADAPTER_TIMEOUT_SECONDS', '2.5'
    )
    try:
        val = float(raw)
        return max(0.05, min(val, 30.0))
    except (TypeError, ValueError):
        return 2.5


def get_configured_path(env_var: str) -> str:
    val = os.environ.get(env_var)
    if val is not None:
        return val.strip()
    return str(getattr(settings, env_var, '') or '').strip()


def load_adapter_instance(env_var: str, protocol: type[Any]) -> tuple[Any | None, str, str | None]:
    """Import and instantiate an adapter from a dotted path without raising."""
    dotted_path = get_configured_path(env_var)
    if not dotted_path:
        return None, '', 'unconfigured'

    try:
        target = import_string(dotted_path)
        instance = target() if isinstance(target, type) else target
    except Exception as exc:
        logger.warning('Failed to load adapter %s (%s): %s', env_var, dotted_path, exc)
        return None, dotted_path, f'load_error: {exc}'

    if not isinstance(instance, protocol):
        logger.warning(
            'Loaded adapter %s (%s) does not satisfy %s',
            env_var,
            dotted_path,
            protocol.__name__,
        )
        return None, dotted_path, f'load_error: does not implement {protocol.__name__}'

    return instance, dotted_path, None


def _run_with_timeout(
    fn: Callable[[], Any],
    timeout_seconds: float,
    validator: Callable[[Any], T],
    adapter_path: str,
) -> AdapterCallResult[T]:
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(fn)
    try:
        raw = future.result(timeout=timeout_seconds)
    except FutureTimeoutError:
        future.cancel()
        logger.warning('Adapter %s timed out after %.2fs', adapter_path, timeout_seconds)
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status='timeout',
            error=f'Adapter timed out after {timeout_seconds:.2f}s',
            adapter_path=adapter_path,
        )
    except Exception as exc:
        logger.warning('Adapter %s raised error: %s', adapter_path, exc)
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status='runtime_error',
            error=str(exc),
            adapter_path=adapter_path,
        )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    try:
        parsed = validator(raw)
    except Exception as exc:
        logger.warning('Adapter %s returned invalid output: %s', adapter_path, exc)
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status='invalid_output',
            error=str(exc),
            adapter_path=adapter_path,
        )

    return AdapterCallResult(
        ok=True,
        result=parsed,
        fallback_used=False,
        status='ok',
        adapter_path=adapter_path,
    )


def invoke_ai_detector(payload: AIDetectorInput) -> AdapterCallResult[AIDetectorOutput]:
    """Invoke the configured AI detector model or report fallback cleanly."""
    instance, path, err = load_adapter_instance(ENV_AI_DETECTOR_PATH, AIDetectorProtocol)
    if instance is None:
        status = 'unconfigured' if err == 'unconfigured' else 'load_error'
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status=status,
            error=None if err == 'unconfigured' else err,
            adapter_path=path,
        )
    return _run_with_timeout(
        lambda: instance.analyze(payload),
        get_adapter_timeout(),
        AIDetectorOutput.from_raw,
        path,
    )


def invoke_llm_guard(payload: LLMGuardInput) -> AdapterCallResult[LLMGuardOutput]:
    """Invoke the configured LLM action-guard model or report fallback cleanly."""
    instance, path, err = load_adapter_instance(ENV_LLM_PATH, LLMGuardProtocol)
    if instance is None:
        status = 'unconfigured' if err == 'unconfigured' else 'load_error'
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status=status,
            error=None if err == 'unconfigured' else err,
            adapter_path=path,
        )
    return _run_with_timeout(
        lambda: instance.evaluate_action(payload),
        get_adapter_timeout(),
        LLMGuardOutput.from_raw,
        path,
    )


def invoke_honeypot_model(payload: HoneypotInput) -> AdapterCallResult[HoneypotOutput]:
    """Invoke the configured honeypot deception model or report fallback cleanly."""
    instance, path, err = load_adapter_instance(ENV_HONEYPOT_PATH, HoneypotProtocol)
    if instance is None:
        status = 'unconfigured' if err == 'unconfigured' else 'load_error'
        return AdapterCallResult(
            ok=False,
            result=None,
            fallback_used=True,
            status=status,
            error=None if err == 'unconfigured' else err,
            adapter_path=path,
        )
    return _run_with_timeout(
        lambda: instance.generate_decoy(payload),
        get_adapter_timeout(),
        HoneypotOutput.from_raw,
        path,
    )


def get_adapters_health() -> dict[str, dict[str, Any]]:
    """Return configuration and load status of all three external model slots."""
    slots = [
        ('ai_detector', ENV_AI_DETECTOR_PATH, AIDetectorProtocol),
        ('llm_guard', ENV_LLM_PATH, LLMGuardProtocol),
        ('honeypot', ENV_HONEYPOT_PATH, HoneypotProtocol),
    ]
    report: dict[str, dict[str, Any]] = {}
    for name, env_var, proto in slots:
        instance, path, err = load_adapter_instance(env_var, proto)
        report[name] = {
            'env_var': env_var,
            'configured_path': path or None,
            'loaded': instance is not None,
            'status': 'ready' if instance is not None else ('unconfigured' if err == 'unconfigured' else 'error'),
            'error': None if err in (None, 'unconfigured') else err,
            'fallback_mode': 'rule_based_fail_safe',
        }
    return report
