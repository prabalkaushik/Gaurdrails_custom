# Comprehensive Guardrails API

 guardrails for security and output correctness.

## Features

### Guardrails Implemented

1. **Input Guardrails**
   - Prompt injection detection
   - PII detection (Presidio + regex)
   - Toxicity/NSFW filtering
   - Rate limiting (per client)
   - Length validation
   - Gibberish detection
   - Language restriction
   - Malicious phrase blocking

2. **SQL Guardrails**
   - Dangerous operation blocking (DROP, TRUNCATE, etc.)
   - SQL injection pattern detection
   - Unrestricted DELETE/UPDATE blocking
   - Sensitive entity access blocking
   - Length validation

3. **Output Guardrails**
   - Blocked phrase detection
   - PII leakage prevention
   - Gibberish detection
   - Consistency checks (output matches input)
   - Length validation
   - Output sanitization
   - **LLM-based hallucination detection** (only when enabled and for substantial outputs)

4. **Additional Security**
   - Rate limiting with sliding window
   - Confidence scoring
   - Multi-layer validation
   - Output sanitization

## Setup

1. **Install dependencies:**
```bash
pip install -r requirements.txt
```

2. **Configure environment:**
```bash
cp .env.example .env
# Edit .env and add your OPENAI_API_KEY
```

3. **Run:**
```bash
cd v3
python app.py
```

Or with uvicorn:
```bash
cd v3
uvicorn app:app --reload
```

## Environment Variables

- `OPENAI_API_KEY` - OpenAI API key (for LLM validation only)
- `ENABLE_LLM_VALIDATION` - Enable/disable LLM-based validation (default: true)
- `MAX_INPUT_LENGTH` - Max input length (default: 1000)
- `MAX_OUTPUT_LENGTH` - Max output length (default: 5000)
- `RATE_LIMIT_REQUESTS` - Requests per window (default: 30)
- `RATE_LIMIT_WINDOW_SEC` - Rate limit window in seconds (default: 60)
- `ALLOWED_LANGUAGES` - Comma-separated allowed languages (default: en)

## Note on Presidio / spaCy (PII)

presidio is not implemented as it can fail with 3.13.
## API Endpoints

- `POST /query` - Process query with all guardrails
  - Header: `X-Client-ID` (optional, for rate limiting)
- `POST /sql/validate` - Validate SQL query
- `GET /health` - Health check with guardrail status

## LLM Usage

LLM is used **sparingly** and only for:
- Hallucination detection in outputs (only for outputs > 100 chars)
- Critical validation when other methods aren't sufficient

LLM validation is optional - the system works without it, but with lower confidence scores.

## Guardrail Flow

```
Input → Rate Limit → Length → Injection → PII → Toxicity → Gibberish → Language
  ↓
Processing
  ↓
Output → Length → Blocked Phrases → Gibberish → Consistency → PII → Hallucination (LLM) → Sanitize
```

## Example Usage

```bash
# Valid query
curl -X POST "http://localhost:8000/query" \
  -H "Content-Type: application/json" \
  -H "X-Client-ID: user123" \
  -d '{"query": "What is 2+2?"}'

# SQL validation
curl -X POST "http://localhost:8000/sql/validate" \
  -H "Content-Type: application/json" \
  -d '{"sql": "SELECT * FROM users WHERE id = 1"}'
```
