"""Errors. ``code`` is stable across languages (spec/SPEC.md §11).

Two families, handled differently:

- infrastructure (``retryable=True``): a network or verifier hiccup. Safe to try again.
- rejections: the enclave or a reply failed a check. Never retried; nothing is sent.
"""

from __future__ import annotations

from typing import Literal, Sequence

ErrorCode = Literal[
    "evidence_unavailable",
    "evidence_malformed",
    "verifier_unavailable",
    "attestation_rejected",
    "measurements_changed",
    "signature_unavailable",
    "signature_mismatch",
    "e2ee_failed",
    "reply_unsealed",
    "transport_stopped",
    "unsupported_request",
]


class TeeError(Exception):
    """Every failure this library raises on purpose."""

    def __init__(self, code: ErrorCode, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.retryable = retryable

    @property
    def message(self) -> str:
        return str(self)

    def __repr__(self) -> str:
        return f"TeeError({self.code!r}, {str(self)!r}, retryable={self.retryable})"


class AttestationRejected(TeeError):
    """An attestation failed. ``failures`` has one line per failed non-optional check."""

    def __init__(
        self,
        provider: str,
        model: str,
        failures: Sequence[str],
        report: str,
        code: ErrorCode = "attestation_rejected",
    ) -> None:
        super().__init__(code, f"TEE attestation rejected for {provider}/{model}: {'; '.join(failures)}")
        self.failures: tuple[str, ...] = tuple(failures)
        self.report = report


def is_tee_error(error: object, code: ErrorCode | None = None) -> bool:
    return isinstance(error, TeeError) and (code is None or error.code == code)
