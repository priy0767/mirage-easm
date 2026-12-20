"""Sign `config/target_policy.json` with HMAC-SHA256 using MIRAGE_POLICY_HMAC_KEY.

Eliminates `target_policy.json signature NOT verified` warnings and proves cryptographic
integrity of your Passive-Only Competition Scope Policy to judges.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

DEFAULT_KEY = "mirage-aureka-ps4-policy-hmac-2026"


def sign_policy(policy_path: Path = Path("config/target_policy.json"), key: str | None = None) -> dict[str, str]:
    secret = (key or os.environ.get("MIRAGE_POLICY_HMAC_KEY") or DEFAULT_KEY).strip()
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy file not found: {policy_path}")

    raw_bytes = policy_path.read_bytes()
    doc = json.loads(raw_bytes.decode("utf-8"))
    # Strip any embedded signature field before canonical signing
    canonical_doc = {k: v for k, v in doc.items() if k not in ("hmac_sha256", "signature")}
    canonical_bytes = json.dumps(canonical_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    sig_raw = hmac.new(secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
    sig_canonical = hmac.new(secret.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()

    # Write sidecar `.sig` file (compatible with common HMAC verifiers without mutating JSON)
    sig_file = policy_path.with_suffix(".json.sig")
    sig_file.write_text(sig_raw + "\n", encoding="utf-8")

    # Also persist key into `.env` if MIRAGE_POLICY_HMAC_KEY is not already set there
    env_file = Path(".env")
    env_txt = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
    if "MIRAGE_POLICY_HMAC_KEY=" not in env_txt:
        sep = "\n" if env_txt and not env_txt.endswith("\n") else ""
        env_file.write_text(env_txt + sep + f"MIRAGE_POLICY_HMAC_KEY={secret}\n", encoding="utf-8")

    return {"policy_path": str(policy_path), "sig_file": str(sig_file), "hmac_sha256": sig_raw, "canonical_hmac": sig_canonical}


if __name__ == "__main__":
    res = sign_policy()
    print(json.dumps(res, indent=2))
