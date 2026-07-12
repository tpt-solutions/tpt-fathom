"""Thin HTTP clients for the LLM providers `extract.py` can use.

Stdlib-only (`urllib.request`), matching the no-extra-deps convention already used by
`tools/fuzz/fuzz_gen.py` — this tool needs no `pip install` to run, just an API key (or,
for Ollama, a locally running server).

Each provider exposes the same shape: `generate(model, system_prompt, user_prompt,
api_key, base_url, max_tokens) -> str`, returning the model's raw text response.
"""
import json
import os
import urllib.error
import urllib.request

DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-4-5",
    "openrouter": "anthropic/claude-sonnet-4.5",
    "ollama": "llama3.1",
}

DEFAULT_BASE_URLS = {
    "anthropic": "https://api.anthropic.com",
    "openrouter": "https://openrouter.ai/api/v1",
    "ollama": "http://localhost:11434",
}

API_KEY_ENV_VARS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "ollama": None,  # local server, no key
}


def _post_json(url: str, headers: dict, body: dict) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{url} -> HTTP {e.code}: {detail}") from e


def _generate_anthropic(model, system_prompt, user_prompt, api_key, base_url, max_tokens):
    resp = _post_json(
        f"{base_url}/v1/messages",
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        body={
            "model": model,
            "max_tokens": max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        },
    )
    return "".join(block.get("text", "") for block in resp.get("content", []))


def _generate_openrouter(model, system_prompt, user_prompt, api_key, base_url, max_tokens):
    resp = _post_json(
        f"{base_url}/chat/completions",
        headers={
            "content-type": "application/json",
            "authorization": f"Bearer {api_key}",
        },
        body={
            "model": model,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        },
    )
    return resp["choices"][0]["message"]["content"]


def _generate_ollama(model, system_prompt, user_prompt, api_key, base_url, max_tokens):
    resp = _post_json(
        f"{base_url}/api/chat",
        headers={"content-type": "application/json"},
        body={
            "model": model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {"num_predict": max_tokens},
        },
    )
    return resp["message"]["content"]


_GENERATORS = {
    "anthropic": _generate_anthropic,
    "openrouter": _generate_openrouter,
    "ollama": _generate_ollama,
}


def generate(
    provider: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    api_key: str | None,
    base_url: str | None,
    max_tokens: int = 8000,
) -> str:
    if provider not in _GENERATORS:
        raise ValueError(f"unknown provider {provider!r}; choose from {sorted(_GENERATORS)}")

    env_var = API_KEY_ENV_VARS[provider]
    if api_key is None and env_var is not None:
        api_key = os.environ.get(env_var)
    if api_key is None and env_var is not None:
        raise RuntimeError(
            f"no API key for provider '{provider}': pass --api-key or set ${env_var}"
        )

    resolved_base_url = (base_url or DEFAULT_BASE_URLS[provider]).rstrip("/")
    return _GENERATORS[provider](model, system_prompt, user_prompt, api_key, resolved_base_url, max_tokens)
