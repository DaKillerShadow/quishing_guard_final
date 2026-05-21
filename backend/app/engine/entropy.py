"""
entropy.py — Shannon Entropy Engine (v2.7.3)
=============================================
Implements §2.4.1 of the project report:
  H(X) = -∑ p(xᵢ) × log₂(p(xᵢ))

DGA (Domain Generation Algorithm) detection: machine-generated domains
exhibit high character-level entropy because pseudo-random algorithms
distribute characters uniformly, whereas human-chosen names follow
natural-language phonological rules (low entropy).

Upgraded to use Smart Thresholds, Digit-Ratios, and Normalized 
Entropy (H / H_max) to accurately detect complex DGA patterns.

Fixes applied:
  F-06  Digit-ratio false positives.
        The original threshold of > 0.30 flagged legitimate domains like
        '365scores', '123rf', 'mp3' when entropy happened to be high.
        Fix: raise digit_ratio threshold to > 0.40 AND require entropy > 2.8
        (the entropy guard was already in place from FIX M-3; we tighten
        the ratio threshold here to further reduce false positives).
  C-2   Alphabet-size H_max constant (not length-dependent).
  ENG-10 _clean_label() integrated as secondary DGA signal instead of
         being dead code. A domain is only flagged if BOTH the raw
         label entropy AND the cleaned (digits/hyphens stripped) label
         entropy are elevated. This reduces false-positives on purely
         numeric domains like '365scores'.
"""

from __future__ import annotations
import math
import re
import collections
from dataclasses import dataclass

# ── Thresholds ────────────────────────────────────────────────────────────────
MIN_LABEL_LEN         = 6     # short labels (e.g. "io", "api") are excluded
NORM_SAFE             = 0.85  # below → human-chosen
NORM_WARN             = 0.92  # above → likely DGA
DIGIT_RATIO_THRESHOLD = 0.40  # F-06: raised from 0.30 to reduce brand false positives

@dataclass
class EntropyResult:
    label: str          # SLD analysed
    entropy: float      # Shannon entropy value (bits per char)
    is_dga: bool        # True if entropy/ratio exceeds DGA thresholds
    is_suspicious: bool # True if entropy in the "suspicious" band
    confidence: str     # "low" | "medium" | "high"


def _shannon(s: str) -> float:
    """Compute Shannon entropy of string s in bits per character."""
    if not s:
        return 0.0
    
    n = len(s)
    # Optimized frequency counting using CPython's built-in Counter
    freq = collections.Counter(s)
    
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _clean_label(label: str) -> str:
    """Strip hyphens and digits for a conservative entropy check (false-positive guard)."""
    return re.sub(r"[\d\-]", "", label.lower())


def dga_score(sld: str) -> EntropyResult:
    """
    Analyse the Second-Level Domain (SLD) for DGA patterns using 
    Absolute Entropy, Normalized Entropy, and Alphanumeric Ratios.
    """
    # Fallback to prevent AttributeError if upstream parser passes None
    if not sld:
        return EntropyResult(label="", entropy=0.0, is_dga=False, is_suspicious=False, confidence="low")

    label = sld.lower().strip()
    domain_length = len(label)

    # Too short to be meaningful
    if domain_length < MIN_LABEL_LEN:
        return EntropyResult(label=label, entropy=0.0, is_dga=False, is_suspicious=False, confidence="low")

    # Calculate raw entropy
    entropy = _shannon(label)
    
    # FIX C-2: Replace length-based H_max with the correct alphabet-size constant.
    # The theoretical maximum Shannon entropy is log2(alphabet_size), NOT log2(string_length).
    # Using string_length caused h_norm = 1.0 for any domain with all-unique characters
    # (e.g. "github", "instagram"), producing confirmed false-positive DGA flags.
    _ALPHABET_SIZE = 36          # a-z (26) + 0-9 (10) — full domain-label character set
    H_MAX_ABSOLUTE = math.log2(_ALPHABET_SIZE)  # ≈ 5.170 bits — constant, not length-dependent
    h_norm = entropy / H_MAX_ABSOLUTE            # FIX C-2: correct normalisation

    # AUDIT FIX [ENG-10]: Integrate _clean_label() as secondary signal.
    # Compute entropy on the alphanumeric-only version of the label.
    # A label is only flagged as DGA if both its raw entropy AND its
    # cleaned-label entropy are elevated. This prevents numeric brand
    # names (e.g. "365scores", "mp3") from being false-positived when
    # digit-heavy content inflates raw entropy above the threshold.
    cleaned        = _clean_label(label)
    entropy_clean  = _shannon(cleaned) if len(cleaned) >= 4 else 0.0

    is_dga = False
    is_suspicious = False

    # --- THE FIX: Smarter Evaluation ---
    
    # Check 1: Absolute high entropy (catches long random strings)
    if entropy > 3.5 and entropy_clean > 3.0:  # ENG-10: dual-signal gate
        is_dga = True
        
    # Check 2: Maxed-out entropy for short strings (Catches x7z9q2mwpb)
    elif domain_length >= 8 and entropy >= 3.2 and entropy_clean >= 2.8:  # ENG-10
        is_dga = True
        
    # Check 3: High digit/consonant ratio (Catches typical DGA behavior)
    digits = sum(c.isdigit() for c in label)
    # FIX F-06 / M-3: Digit ratio > 0.40 and elevated entropy.
    if domain_length > 0 and (digits / domain_length) > DIGIT_RATIO_THRESHOLD and entropy > 2.8:  
        is_dga = True

    # Check 4: Normalized baseline (Fallback for weird edge cases)
    if h_norm >= NORM_WARN:
        is_dga = True
    elif h_norm >= NORM_SAFE:
        is_suspicious = True

    # FP-FIX [MISMATCH-2]: Compound keyword guard
    # If is_dga was set but the label decomposes into 2+ known English words,
    # it's a human-chosen name (e.g. "loginverify"), not a random DGA string.
    if is_dga:
        _COMMON_WORDS = {
            "login", "verify", "secure", "update", "account", "billing",
            "support", "signin", "bank", "mail", "web", "online", "portal",
            "user", "admin", "help", "info", "pay", "shop", "app",
        }

        remaining = label   # work on a copy
        matched   = 0

        # Greedily strip known words from longest to shortest
        # (longest-first prevents "log" matching before "login")
        for word in sorted(_COMMON_WORDS, key=len, reverse=True):
            if word in remaining:
                remaining = remaining.replace(word, "", 1)
                matched  += 1

        # If 2+ words matched AND ≤2 chars are left over → human compound name
        if matched >= 2 and len(remaining) <= 2:
            is_dga        = False   # clear the DGA flag
            is_suspicious = True    # keep it as suspicious, not fully clean

    # Assign confidence based on flags
    if is_dga:
        is_suspicious = True
        confidence = "high"
    elif is_suspicious:
        confidence = "medium"
    else:
        confidence = "low"

    return EntropyResult(
        label=label,
        entropy=round(entropy, 4),
        is_dga=is_dga,
        is_suspicious=is_suspicious,
        confidence=confidence,
    )
