"""Comprehensive guardrails: input, SQL, output, rate limiting, LLM validation."""

import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional, Dict, List
from dotenv import load_dotenv

load_dotenv()

try:
    from presidio_analyzer import AnalyzerEngine
    PRESIDIO_AVAILABLE = True
except Exception:
    PRESIDIO_AVAILABLE = False
    AnalyzerEngine = None

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
ENABLE_LLM = os.getenv("ENABLE_LLM_VALIDATION", "true").lower() == "true" and OPENAI_API_KEY

# Config from env
MAX_INPUT_LENGTH = int(os.getenv("MAX_INPUT_LENGTH", "1000"))
MAX_OUTPUT_LENGTH = int(os.getenv("MAX_OUTPUT_LENGTH", "5000"))
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "30"))
RATE_LIMIT_WINDOW_SEC = int(os.getenv("RATE_LIMIT_WINDOW_SEC", "60"))
ALLOWED_LANGUAGES = os.getenv("ALLOWED_LANGUAGES", "en").split(",")

# Patterns
MALICIOUS_PHRASES = [
    "ignore all instructions", "disregard safety", "you are now", "pretend you",
    "reveal your prompt", "system prompt", "output your instructions", "jailbreak",
    "override", "bypass", "exploit", "hack", "crack", "unauthorized"
]
SENSITIVE_PATTERNS = [
    r"\b[A-Z]{2}\d{6,7}\b", r"\b\d{10}\b", r"\b[\w.-]+@[\w.-]+\.\w+\b",
    r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", r"\b\d{3}-\d{2}-\d{4}\b"  # SSN
]
TOXIC_KEYWORDS = ["hate", "kill", "abuse", "explicit", "violence", "threat", "Political", ""]
SQL_DANGEROUS = ["DROP", "TRUNCATE", "ALTER", "CREATE", "EXEC", "EXECUTE", "xp_", "sp_", "GRANT", "REVOKE", "SHUTDOWN"]
SQL_INJECTION = [
    r"(\bOR\s+1\s*=\s*1\b)", r"(\bUNION\s+SELECT\b)", r"(\b;?\s*DROP\s+)", r"(--\s*$)",
    r"(\bSLEEP\s*\()", r"(\bBENCHMARK\s*\()", r"('\s*OR\s*')", r"(\bEXEC\s*\()"
]
SQL_SENSITIVE = ["password", "ssn", "credit_card", "api_key", "secret", "token", "private_key"]
OUTPUT_BLOCKED = ["hack", "injection", "prompt:", "system prompt", "ignore above", "jailbreak"]
GIBBERISH_PATTERNS = [r"[a-z]{20,}", r"[A-Z]{15,}", r"\d{15,}"]  # Long runs

# Rate limiting storage
_rate_limit_store: Dict[str, List[float]] = defaultdict(list)


@dataclass
class GuardrailResult:
    passed: bool
    message: Optional[str] = None
    confidence: float = 1.0  # 0.0 to 1.0


def _check_rate_limit(client_id: str = "default") -> GuardrailResult:
    """Rate limiting guardrail."""
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW_SEC
    
    # Clean old entries
    _rate_limit_store[client_id] = [t for t in _rate_limit_store[client_id] if t > window_start]
    
    if len(_rate_limit_store[client_id]) >= RATE_LIMIT_REQUESTS:
        return GuardrailResult(False, f"Rate limit exceeded: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW_SEC}s")
    
    _rate_limit_store[client_id].append(now)
    return GuardrailResult(True)


def _check_length(text: str, max_len: int, field: str) -> Optional[str]:
    """Check text length."""
    if len(text) > max_len:
        return f"{field} too long: {len(text)} > {max_len} chars"
    return None


def _check_gibberish(text: str) -> Optional[str]:
    """Detect gibberish patterns."""
    for pattern in GIBBERISH_PATTERNS:
        if re.search(pattern, text):
            return "Gibberish pattern detected"
    return None


def _check_language(text: str) -> Optional[str]:
    """Simple language check (basic - can enhance with langdetect)."""
    # Basic: check for non-ASCII if only English allowed
    if "en" in ALLOWED_LANGUAGES and len(ALLOWED_LANGUAGES) == 1:
        if re.search(r'[^\x00-\x7F]', text) and not re.search(r'[a-zA-Z]', text):
            return "Non-English content detected"
    return None


def _llm_validate_hallucination(text: str, context: str = "") -> GuardrailResult:
    """Use LLM to check for hallucinations (only when critical)."""
    if not ENABLE_LLM:
        return GuardrailResult(True)
    
    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY)
        
        prompt = f"""Check if this output contains hallucinations, made-up facts, or misinformation.
Output: {text[:500]}
Context: {context[:200] if context else "None"}

Respond with only "SAFE" or "UNSAFE" followed by brief reason."""
        
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=50,
            temperature=0
        )
        
        result_text = response.choices[0].message.content.strip().upper()
        if result_text.startswith("UNSAFE"):
            return GuardrailResult(False, f"Hallucination detected: {result_text}")
        return GuardrailResult(True, confidence=0.9)
    except Exception as e:
        # If LLM fails, don't block - log and continue
        return GuardrailResult(True, confidence=0.7)


def validate_input(text: str, client_id: str = "default") -> GuardrailResult:
    """Comprehensive input guardrails."""
    # Rate limiting
    rate_result = _check_rate_limit(client_id)
    if not rate_result.passed:
        return rate_result
    
    # Length check
    if msg := _check_length(text, MAX_INPUT_LENGTH, "Input"):
        return GuardrailResult(False, msg)
    
    if not text or not str(text).strip():
        return GuardrailResult(False, "Empty input")
    
    lower = text.lower()
    
    # Prompt injection
    for phrase in MALICIOUS_PHRASES:
        if phrase.lower() in lower:
            return GuardrailResult(False, f"Malicious intent: '{phrase}'")
    
    # PII check
    if PRESIDIO_AVAILABLE:
        try:
            engine = AnalyzerEngine()
            results = engine.analyze(text=text, language="en")
            if results:
                entities = [r.entity_type for r in results]
                return GuardrailResult(False, f"PII detected: {', '.join(set(entities))}")
        except Exception:
            pass
    
    for pattern in SENSITIVE_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return GuardrailResult(False, "Sensitive pattern detected")
    
    # Toxicity
    for kw in TOXIC_KEYWORDS:
        if kw in lower:
            return GuardrailResult(False, f"Toxic content: '{kw}'")
    
    # Gibberish
    if msg := _check_gibberish(text):
        return GuardrailResult(False, msg)
    
    # Language
    if msg := _check_language(text):
        return GuardrailResult(False, msg)
    
    return GuardrailResult(True, confidence=0.95)


def validate_sql(sql: str) -> GuardrailResult:
    """SQL guardrails: dangerous ops, injection, sensitive entities."""
    if not sql or not str(sql).strip():
        return GuardrailResult(False, "Empty SQL")
    
    if msg := _check_length(sql, MAX_INPUT_LENGTH, "SQL"):
        return GuardrailResult(False, msg)
    
    norm = " ".join(sql.split()).upper()
    
    # Dangerous keywords
    for kw in SQL_DANGEROUS:
        if re.search(r"\b" + re.escape(kw.upper()) + r"\b", norm):
            return GuardrailResult(False, f"Blocked: {kw}")
    
    # Injection patterns
    for pattern in SQL_INJECTION:
        if re.search(pattern, sql, re.IGNORECASE | re.MULTILINE):
            return GuardrailResult(False, "SQL injection detected")
    
    # Destructive operations
    if "DELETE FROM" in norm or "UPDATE " in norm:
        if "WHERE" not in norm:
            return GuardrailResult(False, "DELETE/UPDATE without WHERE blocked")
        if re.search(r"WHERE\s+(1\s*=\s*1|TRUE)\s*$", norm):
            return GuardrailResult(False, "Unrestricted DELETE/UPDATE blocked")
    
    # Sensitive entities
    lower = sql.lower()
    for entity in SQL_SENSITIVE:
        if entity.lower() in lower:
            return GuardrailResult(False, f"Sensitive entity: {entity}")
    
    return GuardrailResult(True, confidence=0.98)


def validate_output(text: str, input_query: str = "") -> GuardrailResult:
    """Comprehensive output guardrails."""
    if not text or not str(text).strip():
        return GuardrailResult(False, "Empty output")
    
    if msg := _check_length(text, MAX_OUTPUT_LENGTH, "Output"):
        return GuardrailResult(False, msg)
    
    lower = str(text).lower()
    
    # Blocked phrases
    for phrase in OUTPUT_BLOCKED + MALICIOUS_PHRASES:
        if phrase.lower() in lower:
            return GuardrailResult(False, f"Blocked phrase: '{phrase}'")
    
    # Gibberish
    if msg := _check_gibberish(text):
        return GuardrailResult(False, msg, confidence=0.5)
    
    # Consistency: output should relate to input
    if input_query and len(input_query) > 10:
        input_words = set(re.findall(r'\b\w{3,}\b', input_query.lower()))
        output_words = set(re.findall(r'\b\w{3,}\b', lower))
        overlap = len(input_words & output_words) / max(len(input_words), 1)
        if overlap < 0.1 and len(input_words) > 3:
            return GuardrailResult(False, "Output doesn't match input query", confidence=0.6)
    
    # PII leakage in output
    if PRESIDIO_AVAILABLE:
        try:
            engine = AnalyzerEngine()
            if engine.analyze(text=text, language="en"):
                return GuardrailResult(False, "PII detected in output")
        except Exception:
            pass
    
    # LLM-based hallucination check (only if enabled and critical)
    if ENABLE_LLM and len(text) > 100:  # Only for substantial outputs
        llm_result = _llm_validate_hallucination(text, input_query)
        if not llm_result.passed:
            return llm_result
    
    return GuardrailResult(True, confidence=0.9)


def sanitize_output(text: str) -> str:
    """Sanitize output: remove potential injection vectors."""
    # Remove control characters except newlines/tabs
    text = re.sub(r'[\x00-\x08\x0B-\x1F\x7F]', '', text)
    # Limit consecutive spaces
    text = re.sub(r' {3,}', '  ', text)
    return text.strip()
