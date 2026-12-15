"""Central config, loaded from .env / environment. Never hardcode secrets here."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PARAM_WORDLIST = PACKAGE_ROOT / "wordlists" / "param_names.txt"
DEFAULT_HEADER_WORDLIST = PACKAGE_ROOT / "wordlists" / "header_names.txt"


@dataclass
class Config:
    oob_host: str = field(default_factory=lambda: os.getenv("SSRF_RECON_OOB_HOST", ""))
    oob_shared_secret: str = field(
        default_factory=lambda: os.getenv("SSRF_RECON_OOB_SHARED_SECRET", "")
    )
    proxy: str | None = field(default_factory=lambda: os.getenv("SSRF_RECON_PROXY") or None)
    canary_url: str = field(
        default_factory=lambda: os.getenv("SSRF_RECON_CANARY_URL", "http://example.com/")
    )
    canary_string: str = field(
        default_factory=lambda: os.getenv("SSRF_RECON_CANARY_STRING", "Example Domain")
    )
    max_concurrency: int = field(
        default_factory=lambda: int(os.getenv("SSRF_RECON_MAX_CONCURRENCY", "10"))
    )
    request_delay_ms: int = field(
        default_factory=lambda: int(os.getenv("SSRF_RECON_REQUEST_DELAY_MS", "50"))
    )
    param_wordlist: Path = DEFAULT_PARAM_WORDLIST
    header_wordlist: Path = DEFAULT_HEADER_WORDLIST

    httpworkbench_api_key: str = field(
        default_factory=lambda: os.getenv("HTTPWORKBENCH_API_KEY", "")
    )
    httpworkbench_base_url: str = field(
        default_factory=lambda: os.getenv("HTTPWORKBENCH_BASE_URL", "https://httpworkbench.com")
    )

    def require_oob(self) -> None:
        if not self.oob_host or not self.oob_shared_secret:
            raise RuntimeError(
                "SSRF_RECON_OOB_HOST and SSRF_RECON_OOB_SHARED_SECRET must be set "
                "(copy .env.example to .env) before running OOB confirmation."
            )

    def require_httpworkbench(self) -> None:
        if not self.httpworkbench_api_key:
            raise RuntimeError(
                "HTTPWORKBENCH_API_KEY not set in .env — create a scoped key "
                "(instances:read, instances:write, logs:read) under "
                "Settings -> API Keys at https://httpworkbench.com/settings"
            )


def load_config() -> Config:
    return Config()
