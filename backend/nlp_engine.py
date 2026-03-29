"""
nlp_engine.py
─────────────
Wraps spaCy + Microsoft Presidio into a single callable.

Presidio handles:
  - EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, IBAN_CODE
  - US_SSN, US_PASSPORT, US_DRIVER_LICENSE
  - IP_ADDRESS, URL, LOCATION, DATE_TIME, NRP

spaCy (en_core_web_lg) adds:
  - PERSON  — contextual name detection
  - ORG     — organisation names
  - GPE     — geopolitical entities (cities, countries)

Custom recognisers add Indian PII:
  - AADHAAR_NUMBER  (12 digit, groups of 4)
  - PAN_CARD        (ABCDE1234F pattern)
  - INDIAN_PHONE    (+91 variants)
"""

import re
from typing import List

from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


# ─────────────────────────────────────────────────────────────────────────────
# 1.  Build the spaCy-backed NLP engine for Presidio
# ─────────────────────────────────────────────────────────────────────────────

def _build_nlp_engine():
    """Returns a Presidio NlpEngine backed by spaCy en_core_web_lg."""
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
    })
    return provider.create_engine()


# ─────────────────────────────────────────────────────────────────────────────
# 2.  Custom recognisers for Indian PII
# ─────────────────────────────────────────────────────────────────────────────

def _aadhaar_recogniser() -> PatternRecognizer:
    """Matches 12-digit Aadhaar numbers (optional spaces/dashes every 4 digits)."""
    pattern = Pattern(
        name="aadhaar",
        regex=r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        score=0.85,
    )
    return PatternRecognizer(
        supported_entity="AADHAAR_NUMBER",
        patterns=[pattern],
        context=["aadhaar", "uid", "unique identification"],
    )


def _pan_recogniser() -> PatternRecognizer:
    """Matches PAN card: 5 letters + 4 digits + 1 letter (e.g. ABCDE1234F)."""
    pattern = Pattern(
        name="pan_card",
        regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        score=0.9,
    )
    return PatternRecognizer(
        supported_entity="IN_PAN",
        patterns=[pattern],
        context=["pan", "permanent account number", "income tax"],
    )


def _indian_phone_recogniser() -> PatternRecognizer:
    """Matches Indian mobile numbers with +91 prefix or 10-digit starting with 6-9."""
    pattern = Pattern(
        name="indian_phone",
        regex=r"(?:\+91[\s\-]?)?[6-9]\d{9}\b",
        score=0.75,
    )
    return PatternRecognizer(
        supported_entity="IN_PHONE",
        patterns=[pattern],
        context=["phone", "mobile", "contact", "call", "whatsapp", "number"],
    )


# ─────────────────────────────────────────────────────────────────────────────
# 3.  Risk level mapping
# ─────────────────────────────────────────────────────────────────────────────

RISK_MAP: dict[str, int] = {
    # Critical — financial / government ID
    "CREDIT_CARD":          3,
    "IBAN_CODE":            3,
    "US_SSN":               3,
    "US_PASSPORT":          3,
    "US_DRIVER_LICENSE":    3,
    "AADHAAR_NUMBER":       3,
    "IN_PAN":               3,
    # High — direct contact / account
    "EMAIL_ADDRESS":        2,
    "PHONE_NUMBER":         2,
    "IN_PHONE":             2,
    "IP_ADDRESS":           2,
    # Medium — contextual / indirect
    "PERSON":               2,
    "LOCATION":             1,
    "GPE":                  1,
    "ORG":                  1,
    "URL":                  1,
    "DATE_TIME":            1,
    "NRP":                  1,
}

def risk_level(entity_type: str) -> int:
    return RISK_MAP.get(entity_type, 1)


# ─────────────────────────────────────────────────────────────────────────────
# 4.  Assembled engine singleton
# ─────────────────────────────────────────────────────────────────────────────

class PIIEngine:
    """
    Singleton wrapper.  Initialises once on first use (model load is slow).
    Usage:
        engine = PIIEngine()
        results = engine.analyse("My email is a@b.com")
        clean, mapping = engine.anonymise("My email is a@b.com", results)
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._init()
        return cls._instance

    def _init(self):
        print("[PII Engine] Loading spaCy en_core_web_lg …", flush=True)
        nlp_engine = _build_nlp_engine()

        self.analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=["en"],
        )
        # Register custom Indian PII recognisers
        self.analyzer.registry.add_recognizer(_aadhaar_recogniser())
        self.analyzer.registry.add_recognizer(_pan_recogniser())
        self.analyzer.registry.add_recognizer(_indian_phone_recogniser())

        self.anonymizer = AnonymizerEngine()
        print("[PII Engine] Ready.", flush=True)

    # ── Public API ────────────────────────────────────────────────────────

    def analyse(self, text: str, language: str = "en") -> List[RecognizerResult]:
        """Return a list of Presidio RecognizerResult objects."""
        return self.analyzer.analyze(text=text, language=language)

    def anonymise(
        self,
        text: str,
        results: List[RecognizerResult],
    ) -> tuple[str, dict[str, str]]:
        """
        Replace each entity with a semantic tag like [EMAIL_ADDRESS_1].
        Returns (sanitised_text, tag_map) where tag_map maps tag → original value.
        """
        if not results:
            return text, {}

        # Sort by position so we can build the tag map by index
        sorted_results = sorted(results, key=lambda r: r.start)
        counters: dict[str, int] = {}
        operators: dict[str, OperatorConfig] = {}
        tag_map: dict[str, str] = {}

        # Build per-entity replace operators
        for r in sorted_results:
            cnt = counters.get(r.entity_type, 0) + 1
            counters[r.entity_type] = cnt
            tag = f"[{r.entity_type}_{cnt}]"
            original = text[r.start:r.end]
            tag_map[tag] = original
            # Presidio anonymizer uses entity_type as the operator key
            operators[r.entity_type] = OperatorConfig(
                "replace", {"new_value": tag}
            )

        anonymized = self.anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=operators,
        )
        return anonymized.text, tag_map
