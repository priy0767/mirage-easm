"""Phase 1 visual fingerprinting — archived URLScan screenshots, pHash/dHash, favicon mmh3 & dom_hash.

Strictly passive: operates ONLY on archived screenshot bytes, favicons, and DOM HTML retrieved from
URLScan archives / local replay_cache. Zero live headless browsing.
"""
from __future__ import annotations

import base64
import io
import math
import re
import struct
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional

from core.evidence_store import sha256_hex

_PARKED_OR_BLOCK_RE = re.compile(
    r"\b(domain\s+for\s+sale|buy\s+this\s+domain|parked\s+free|sedo\s+domain|"
    r"403\s+forbidden|access\s+denied|attention\s+required!\s*\|\s*cloudflare|"
    r"under\s+construction|coming\s+soon|default\s+web\s+site\s+page)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class VisualFingerprintResult:
    phash: Optional[str]
    dhash: Optional[str]
    favicon_mmh3: Optional[int]
    favicon_sha256: Optional[str]
    dom_hash: Optional[str]
    page_title: Optional[str]
    is_parked_or_error: bool
    is_blank_image: bool
    screenshot_path: Optional[str]
    baseline_hamming_distance: Optional[int] = None
    similarity_score: Optional[float] = None


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    """Signed 32-bit MurmurHash3 (uses C `mmh3` if installed, else exact pure-Python fallback)."""
    try:
        import mmh3 as _mmh3  # type: ignore
        return int(_mmh3.hash(data, seed))
    except ImportError:
        pass

    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for block_start in range(0, nblocks * 4, 4):
        k1 = struct.unpack_from("<I", data, block_start)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= data[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= (h1 >> 16)
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= (h1 >> 13)
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= (h1 >> 16)
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def favicon_mmh3(favicon_bytes: bytes) -> int:
    """Shodan-compatible favicon MurmurHash3 (base64 with 76-char newlines, RFC 2045)."""
    b64 = base64.encodebytes(favicon_bytes)
    return murmurhash3_32(b64)


def _bits_to_hex(bits: list[int]) -> str:
    val = 0
    for b in bits:
        val = (val << 1) | (1 if b else 0)
    return f"{val:016x}"


def compute_image_hashes(png_bytes: bytes) -> tuple[Optional[str], Optional[str], bool]:
    """Compute (phash_hex, dhash_hex, is_blank) from PNG/JPEG bytes."""
    if not png_bytes:
        return None, None, True
    try:
        from PIL import Image, ImageStat
    except ImportError:
        return None, None, False

    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("L")
    except Exception:
        return None, None, True

    stat = ImageStat.Stat(img)
    is_blank = bool(stat.stddev and stat.stddev[0] < 2.0)

    try:
        import imagehash  # type: ignore
        ph = str(imagehash.phash(img))
        dh = str(imagehash.dhash(img))
        return ph.lower().zfill(16), dh.lower().zfill(16), is_blank
    except ImportError:
        pass

    import numpy as np

    resample = getattr(Image, "Resampling", Image).LANCZOS
    small_d = np.asarray(img.resize((9, 8), resample), dtype=np.float32)
    diff = small_d[:, 1:] > small_d[:, :-1]
    dhash_hex = _bits_to_hex([int(x) for x in diff.flatten()])

    small_p = np.asarray(img.resize((32, 32), resample), dtype=np.float64)
    n = 32
    k = np.arange(n)[:, None]
    i = np.arange(n)[None, :]
    dct_mat = np.cos(math.pi * (2.0 * i + 1.0) * k / (2.0 * n))
    dct_mat[0, :] *= math.sqrt(1.0 / n)
    dct_mat[1:, :] *= math.sqrt(2.0 / n)
    dct_2d = dct_mat @ small_p @ dct_mat.T
    low = dct_2d[:8, :8]
    med = float(np.median(low))
    bits = [1 if v > med else 0 for v in low.flatten()]
    phash_hex = _bits_to_hex(bits)
    return phash_hex, dhash_hex, is_blank


def hamming_distance(hash_a: Optional[str], hash_b: Optional[str]) -> Optional[int]:
    if not hash_a or not hash_b:
        return None
    try:
        return (int(hash_a, 16) ^ int(hash_b, 16)).bit_count()
    except ValueError:
        return None


def similarity_from_distance(dist: Optional[int], bits: int = 64) -> Optional[float]:
    if dist is None:
        return None
    return max(0.0, min(1.0, round(1.0 - (dist / float(bits)), 4)))


class _DomSkeletonParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self._in_title = False
        self._title_parts: list[str] = []
        self.has_noindex = False

    def handle_starttag(self, tag: str, attrs):
        t = tag.lower()
        self.tags.append(t)
        if t == "title":
            self._in_title = True
        elif t == "meta":
            a = {k.lower(): (v or "").lower() for k, v in attrs}
            if a.get("name") in ("robots", "googlebot") and "noindex" in a.get("content", ""):
                self.has_noindex = True

    def handle_endtag(self, tag: str):
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str):
        if self._in_title:
            self._title_parts.append(data)

    @property
    def title(self) -> Optional[str]:
        joined = " ".join(" ".join(self._title_parts).split()).strip()
        return joined or None


def compute_dom_metadata(html: Optional[str]) -> tuple[Optional[str], Optional[str], bool]:
    if not html or not html.strip():
        return None, None, False
    parser = _DomSkeletonParser()
    try:
        parser.feed(html[:250_000])
    except Exception:
        pass
    skeleton = " ".join(parser.tags[:2000])
    dom_hash = sha256_hex(skeleton.encode("utf-8")) if skeleton else sha256_hex(html.encode("utf-8"))
    return dom_hash, parser.title, parser.has_noindex


def is_parked_or_error_page(title: Optional[str], html: Optional[str], http_status: Optional[int] = None) -> bool:
    if http_status in (403, 404, 410, 451, 502, 503):
        return True
    sample = f"{title or ''}\n{(html or '')[:4000]}"
    return bool(_PARKED_OR_BLOCK_RE.search(sample))


def fingerprint_capture(
    *,
    screenshot_bytes: Optional[bytes] = None,
    screenshot_save_path: Optional[Path] = None,
    favicon_bytes: Optional[bytes] = None,
    dom_html: Optional[str] = None,
    page_title: Optional[str] = None,
    http_status: Optional[int] = None,
    baseline_phash: Optional[str] = None,
) -> VisualFingerprintResult:
    saved_path_str: Optional[str] = None
    phash: Optional[str] = None
    dhash: Optional[str] = None
    is_blank = False

    if screenshot_bytes:
        phash, dhash, is_blank = compute_image_hashes(screenshot_bytes)
        if screenshot_save_path is not None:
            screenshot_save_path.parent.mkdir(parents=True, exist_ok=True)
            screenshot_save_path.write_bytes(screenshot_bytes)
            saved_path_str = str(screenshot_save_path)

    fav_mmh3 = favicon_mmh3(favicon_bytes) if favicon_bytes else None
    fav_sha = sha256_hex(favicon_bytes) if favicon_bytes else None
    dom_hash, dom_title, _ = compute_dom_metadata(dom_html)
    title = page_title or dom_title
    parked = is_parked_or_error_page(title, dom_html, http_status=http_status)

    dist = None if (is_blank or parked) else hamming_distance(phash, baseline_phash)
    sim = similarity_from_distance(dist)

    return VisualFingerprintResult(
        phash=phash,
        dhash=dhash,
        favicon_mmh3=fav_mmh3,
        favicon_sha256=fav_sha,
        dom_hash=dom_hash,
        page_title=title,
        is_parked_or_error=parked,
        is_blank_image=is_blank,
        screenshot_path=saved_path_str,
        baseline_hamming_distance=dist,
        similarity_score=sim,
    )
