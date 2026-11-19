"""Shodan REST sessions with per-key rate limits and bounded retries."""

import math
import os
import random
import threading
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import requests
import shodan
from requests.adapters import HTTPAdapter

from utils.logger import get_logger


logger = get_logger("scanners.shodan_client")

_MAX_ATTEMPTS = 3
_MAX_INLINE_WAIT = 60.0
_RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


class _ShodanRequestError(shodan.APIError):
    """A transport failure with a message safe to log."""


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    try:
        if value.isdecimal():
            seconds = float(value)
        else:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            seconds = retry_at.timestamp() - time.time()
    except (ValueError, TypeError, OverflowError, OSError):
        return None
    return max(0.0, seconds) if math.isfinite(seconds) else None


class _RequestLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._next_request_at = 0.0
        self._deferred_until = 0.0

    def wait_for_slot(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._deferred_until:
                    remaining = self._deferred_until - now
                    raise _ShodanRequestError(f"HTTP 429: Retry-After 仍需等待 {remaining:.0f}s")
                remaining = self._next_request_at - now
                if remaining <= 0:
                    self._next_request_at = now + 1.0
                    return
            time.sleep(remaining)

    def defer(self, delay: float) -> None:
        with self._lock:
            until = time.monotonic() + delay
            self._next_request_at = max(self._next_request_at, until)
            if delay > _MAX_INLINE_WAIT:
                # Respect long cooldowns while releasing callers that cannot wait.
                self._deferred_until = max(self._deferred_until, until)


_limiters: dict[str, _RequestLimiter] = {}
_limiters_lock = threading.Lock()


class _ShodanHttpAdapter(HTTPAdapter):
    def __init__(self, limiter: _RequestLimiter):
        super().__init__(max_retries=0)
        self._limiter = limiter

    def send(self, request, **kwargs):
        self._limiter.wait_for_slot()
        response = super().send(request, **kwargs)
        if response.status_code == 429:
            retry_after = _retry_after_seconds(response.headers.get("Retry-After"))
            if retry_after is not None:
                self._limiter.defer(retry_after)
            # The URL query string contains the API key.
            logger.warning(
                "[Shodan] HTTP 429 Too Many Requests: %s %s",
                request.method,
                urlsplit(request.url).path,
            )
        return response


class _ShodanSession(requests.Session):
    def __init__(self, limiter: _RequestLimiter, timeout: tuple[float, float]):
        super().__init__()
        self._limiter = limiter
        self._timeout = timeout
        self.mount("https://", _ShodanHttpAdapter(limiter))
        self.mount("http://", _ShodanHttpAdapter(limiter))

    def request(self, method, url, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self._timeout
        if method.upper() != "GET":
            return super().request(method, url, **kwargs)

        endpoint = urlsplit(url).path
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            status = None
            retry_after = None
            try:
                response = super().request(method, url, **kwargs)
            except requests.exceptions.SSLError as error:
                raise _ShodanRequestError(f"Shodan TLS 連線失敗 {endpoint}") from error
            except (
                requests.exceptions.Timeout,
                requests.exceptions.ConnectionError,
                requests.exceptions.ChunkedEncodingError,
            ) as error:
                reason = type(error).__name__
            else:
                status = response.status_code
                if status not in _RETRYABLE_STATUSES:
                    return response
                reason = f"HTTP {status}"
                retry_after = _retry_after_seconds(response.headers.get("Retry-After"))
                response.close()

            delay = (
                retry_after if retry_after is not None
                else 2 ** (attempt - 1) + random.uniform(0, 0.5)
            )
            if status == 429 and retry_after is None:
                self._limiter.defer(delay)
            if retry_after is not None and retry_after > _MAX_INLINE_WAIT:
                raise _ShodanRequestError(
                    f"{reason} {endpoint}: Retry-After {retry_after:.0f}s，超過本次等待上限"
                )
            if attempt == _MAX_ATTEMPTS:
                raise _ShodanRequestError(f"{reason} {endpoint}（已嘗試 {attempt} 次）")

            logger.warning(
                "[Shodan] %s %s，%.2fs 後重試（第 %d/%d 次嘗試失敗）",
                reason, endpoint, delay, attempt, _MAX_ATTEMPTS,
            )
            if status != 429:
                time.sleep(delay)


class ShodanClient(shodan.Shodan):
    """Keep a private HTTP session and share the rate limit within the process."""

    def __init__(self, api_key: str):
        timeout = (
            float(os.getenv("SHODAN_CONNECT_TIMEOUT", "5")),
            float(os.getenv("SHODAN_READ_TIMEOUT", "60")),
        )
        if any(not math.isfinite(seconds) or seconds <= 0 for seconds in timeout):
            raise ValueError("Shodan 連線與讀取逾時必須是有限的正數")
        super().__init__(api_key)
        with _limiters_lock:
            if api_key not in _limiters:
                _limiters[api_key] = _RequestLimiter()
            limiter = _limiters[api_key]

        self._session.close()
        self._session = _ShodanSession(limiter, timeout)
        self.api_rate_limit = 0

    def _request(self, function, params, service="shodan", method="get", json_data=None):
        try:
            return super()._request(function, params, service, method, json_data)
        except shodan.APIError as error:
            # The SDK wraps exceptions from Session.request as a generic APIError.
            if isinstance(error.__context__, _ShodanRequestError):
                raise error.__context__ from None
            raise

    def close(self) -> None:
        self._session.close()
