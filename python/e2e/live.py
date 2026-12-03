"""Live end-to-end run against the real providers, Intel PCS and NVIDIA NRAS.

    NEAR_API_KEY=... VENICE_API_KEY=... uv run python e2e/live.py
    uv run python e2e/live.py --env-file path/to/.env

Reads NEAR_API_KEY and VENICE_API_KEY from the environment, or from a .env file only when
one is named with ``--env-file`` (the environment wins). No other file is ever read. Key
values are never printed or written. Every step prints PASS / FAIL / SKIP; exits 1 on any
FAIL, 2 on a usage error. Writes out/live-report.json (results and receipts, no keys).
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import os
import sys
import time
from pathlib import Path
from typing import Awaitable, Callable

import httpx

from tee_attest import (
    AttestationReceipt,
    AttestedClient,
    Attestor,
    Receipt,
    TeeError,
    default_verifiers,
    near,
    pinned_client,
    venice,
)

HERE = Path(__file__).resolve().parent
NEAR_MODEL = os.environ.get("NEAR_MODEL", "Qwen/Qwen3.8-27B")
VENICE_MODEL = os.environ.get("VENICE_MODEL", "e2ee-qwen3-8-27b")


def load_keys(path: Path | None) -> dict[str, str]:
    """Read only the two keys we need, from the environment and the named file. Values stay in memory."""
    wanted = {"NEAR_API_KEY", "VENICE_API_KEY"}
    keys = {k: os.environ[k] for k in wanted if os.environ.get(k)}
    if path is not None:
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, value = line.removeprefix("export ").partition("=")
            name, value = name.strip(), value.strip().strip('"').strip("'")
            if name in wanted and name not in keys and value:
                keys[name] = value
    return keys


results: list[dict[str, object]] = []
receipts: list[Receipt] = []


async def step(name: str, run: Callable[[], Awaitable[str]]) -> None:
    started = time.monotonic()
    try:
        detail = await run()
        status = "SKIP" if detail.startswith("SKIP") else "PASS"
    except Exception as error:  # report, never raise: every step runs
        code = f"[{error.code}] " if isinstance(error, TeeError) else ""
        detail, status = f"{code}{type(error).__name__}: {error}"[:600], "FAIL"
    ms = int((time.monotonic() - started) * 1000)
    results.append({"step": name, "status": status, "detail": detail, "ms": ms})
    print(f"{status:<4} {name} ({ms} ms)\n     {detail}", flush=True)


def needs(ok: bool, what: str) -> None:
    if not ok:
        raise AssertionError(what)


def ask(model: str, content: str, **extra: object) -> dict[str, object]:
    return {"model": model, "messages": [{"role": "user", "content": content}], "max_tokens": 800, **extra}


async def main() -> int:
    parser = argparse.ArgumentParser(description="Live tee-attest run against NEAR AI Cloud and Venice.")
    parser.add_argument("--env-file", type=Path, help="a .env file holding NEAR_API_KEY / VENICE_API_KEY (never printed)")
    args = parser.parse_args()
    if args.env_file is not None and not args.env_file.is_file():
        print(f"--env-file {args.env_file} is not a file", file=sys.stderr)
        return 2
    keys = load_keys(args.env_file)
    print(f"keys present: NEAR={'NEAR_API_KEY' in keys} VENICE={'VENICE_API_KEY' in keys}\n", flush=True)
    http = httpx.AsyncClient(timeout=httpx.Timeout(300.0, connect=20.0))
    attestor = Attestor(verifiers=default_verifiers(http=http), http=http, on_receipt=receipts.append)
    near_p = near(keys.get("NEAR_API_KEY"))
    venice_p = venice(keys.get("VENICE_API_KEY"))

    async def near_attest() -> str:
        a = await attestor.attest(near_p, NEAR_MODEL)
        needs(a.gateway is not None and a.gateway.ok and a.gateway.tls_spki_sha256 is not None, "gateway TLS binding not verified")
        gateway_checks = ",".join(c.name for c in a.gateway.checks) if a.gateway else ""
        return (
            f"{len(a.trusted)} enclaves trusted; gateway checks: {gateway_checks}; "
            f"model checks: {','.join(c.name for c in a.models[0].checks)}"
        )

    await step("near: attest gateway + model enclaves (Intel DCAP from Intel PCS, NRAS JWT vs NVIDIA JWKS, TLS key observed)", near_attest)

    async def near_chat() -> str:
        c = AttestedClient(attestor, near_p)
        body = await c.chat_completions(ask(NEAR_MODEL, "Reply with exactly the word: pong"))
        last = c.last
        needs(last is not None and last.binding == "exact", f"binding {last and last.binding}: {last and last.detail}")
        assert last is not None
        return f"reply {json.dumps(body['choices'][0]['message']['content'])[:60]}; binding exact: {last.detail}"

    await step("near e2ee (nearai-v3): sealed chat, reply bound by enclave signature over exact bytes", near_chat)

    async def near_tool() -> str:
        c = AttestedClient(attestor, near_p)
        tools = [
            {
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Weather for a city",
                    "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
                },
            }
        ]
        body = await c.chat_completions(ask(NEAR_MODEL, "What's the weather in Paris? Use the tool.", tools=tools, tool_choice="auto"))
        message = body["choices"][0]["message"]
        call = (message.get("tool_calls") or [None])[0]
        needs(call is not None and call["function"]["name"] == "get_weather", f"no tool call: {json.dumps(message)[:200]}")
        needs(c.last is not None and c.last.binding == "exact", f"binding {c.last and c.last.binding}")
        return f"tool call {call['function']['name']}({call['function']['arguments']}); binding exact"

    await step("near e2ee: tool definitions sealed, model's tool call returned and signature-checked", near_tool)

    async def near_stream() -> str:
        before = sum(1 for r in receipts if isinstance(r, AttestationReceipt))
        c = AttestedClient(attestor, near_p, attest="per-call")
        chunks = [chunk async for chunk in c.stream_chat_completions(ask(NEAR_MODEL, "Count to three."))]
        text = "".join((ch.get("choices") or [{}])[0].get("delta", {}).get("content") or "" for ch in chunks)
        needs(sum(1 for r in receipts if isinstance(r, AttestationReceipt)) == before + 1, "did not attest for this call")
        needs(c.last is not None and c.last.binding == "exact", f"binding {c.last and c.last.binding}")
        return f"streamed {len(chunks)} chunks ({len(text)} chars); fresh attestation + exact signature"

    await step("near e2ee streaming, attest per-call (fresh nonce for this request)", near_stream)

    async def near_pinned() -> str:
        c = AttestedClient(attestor, near_p, wire="tls-pinned-gateway", signatures="background")
        r = await c.post_chat(ask(NEAR_MODEL, "Say hi.", stream=False))
        await r.aread()
        needs(r.status_code == 200, f"HTTP {r.status_code}")
        stats = await c.settle()
        needs(stats.exact == 1, f"stats {stats} {c.last and c.last.detail}")
        spki = (c.attestation.gateway.tls_spki_sha256 if c.attestation and c.attestation.gateway else None) or ""
        await c.aclose()
        return f"TLS pinned to {spki[:16]}…; reply {json.dumps(r.json()['choices'][0]['message']['content'])[:40]}; stats {dataclasses.asdict(stats)}"

    await step("near tls-pinned-gateway: TLS pinned to the attested gateway key, background signature check", near_pinned)

    async def near_wrong_pin() -> str:
        # Attest first (so the failure below can only be the pin), then pin to a key that is not the gateway's.
        attestation = await attestor.attest_cached(near_p, NEAR_MODEL, 600, observe_tls=True)
        needs(attestation.gateway is not None and attestation.gateway.tls_spki_sha256 is not None, "no attested gateway key")
        c = AttestedClient(attestor, near_p, wire="tls-pinned-gateway", pinned_client_factory=lambda _: pinned_client("00" * 32))
        try:
            await c.chat_completions(ask(NEAR_MODEL, "Say hi."))
        except TeeError as error:
            needs(error.code == "network_error", f"expected network_error, got {error.code}: {error}")
            needs(not error.retryable, "a TLS pin mismatch must not be retryable")
            needs("TLS_PIN_MISMATCH" in str(error), f"no TLS_PIN_MISMATCH in: {error}")
            return f"refused before sending: [{error.code}, retryable={error.retryable}] {str(error)[:80]}"
        finally:
            await c.aclose()
        raise AssertionError("connected despite a wrong pin")

    await step("near tls-pinned-gateway: a wrong pin refuses to connect", near_wrong_pin)

    async def venice_attest() -> str:
        a = await attestor.attest(venice_p, VENICE_MODEL)
        return f"{len(a.trusted)} enclave trusted, signer {a.trusted[0].signing_address}; checks: {','.join(c.name for c in a.models[0].checks)}"

    await step("venice: attest model enclave", venice_attest)

    async def venice_chat() -> str:
        c = AttestedClient(attestor, venice_p)
        r = await c.post_chat(ask(VENICE_MODEL, "Reply with exactly the word: pong"))
        if r.status_code == 402:
            return "SKIP: Venice account has no credit (HTTP 402); the attestation above still ran"
        needs(r.status_code == 200, f"HTTP {r.status_code}: {r.text[:200]}")
        body = r.json()
        return f"reply {json.dumps(body['choices'][0]['message']['content'])[:40]}; binding {c.last and c.last.binding}: {c.last and c.last.detail}"

    await step("venice e2ee (dstack-v1): sealed chat, signature checked", venice_chat)

    await http.aclose()
    out = HERE.parent / "out"
    out.mkdir(exist_ok=True)
    (out / "live-report.json").write_text(
        json.dumps({"results": results, "receipts": [dataclasses.asdict(r) for r in receipts]}, indent=2) + "\n"
    )
    near_receipt = next((r for r in receipts if isinstance(r, AttestationReceipt) and r.provider == "near" and r.ok), None)
    if near_receipt:
        print(f"\n{near_receipt.report}")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    passed = sum(1 for r in results if r["status"] == "PASS")
    skipped = sum(1 for r in results if r["status"] == "SKIP")
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
