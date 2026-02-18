# Guardrails

## Overview

This system implements **comprehensive, multi-layer guardrails** to ensure security, correctness, and robustness throughout the input → processing → output pipeline.

## Guardrail Types

### 1. Input Guardrails

#### Rate Limiting
- **Purpose**: Prevent abuse and DoS attacks
- **Implementation**: Sliding window per client ID
- **Config**: `RATE_LIMIT_REQUESTS` (default: 30), `RATE_LIMIT_WINDOW_SEC` (default: 60s)
- **Action**: Block requests exceeding limit

#### Length Validation
- **Purpose**: Prevent buffer overflow and resource exhaustion
- **Config**: `MAX_INPUT_LENGTH` (default: 1000 chars)
- **Action**: Reject inputs exceeding limit

#### Prompt Injection Detection
- **Purpose**: Prevent jailbreak attempts and instruction manipulation
- **Patterns**: "ignore all instructions", "reveal your prompt", "system prompt", etc.
- **Action**: Block malicious intents

#### PII Detection
- **Purpose**: Protect sensitive personal information
- **Methods**: 
  - Presidio Analyzer (if installed)
  - Regex patterns (emails, phone, SSN, credit cards, govt IDs)
- **Action**: Block or flag PII-containing inputs

#### Toxicity/NSFW Filtering
- **Purpose**: Maintain safe and appropriate content
- **Keywords**: hate, kill, abuse, explicit, violence, threat
- **Action**: Block toxic content

#### Gibberish Detection
- **Purpose**: Filter nonsensical or spam inputs
- **Patterns**: Long character runs, excessive repetition
- **Action**: Flag suspicious patterns

#### Language Restriction
- **Purpose**: Enforce language policies
- **Config**: `ALLOWED_LANGUAGES` (default: en)
- **Action**: Block non-allowed languages

### 2. SQL Guardrails

#### Dangerous Operations
- **Blocked**: DROP, TRUNCATE, ALTER, CREATE, EXEC, EXECUTE, GRANT, REVOKE, SHUTDOWN
- **Purpose**: Prevent destructive database operations
- **Action**: Block dangerous SQL keywords

#### SQL Injection Detection
- **Patterns**: OR 1=1, UNION SELECT, SLEEP(), BENCHMARK(), -- comments
- **Purpose**: Prevent SQL injection attacks
- **Action**: Block injection patterns

#### Unrestricted DELETE/UPDATE
- **Purpose**: Prevent catastrophic data loss
- **Rules**: 
  - DELETE/UPDATE must have WHERE clause
  - WHERE 1=1 or WHERE TRUE is blocked
- **Action**: Block unrestricted operations

#### Sensitive Entity Access
- **Blocked Tables/Columns**: password, ssn, credit_card, api_key, secret, token, private_key
- **Purpose**: Prevent access to sensitive data
- **Action**: Block references to sensitive entities

### 3. Output Guardrails

#### Blocked Phrases
- **Purpose**: Prevent system information leakage
- **Patterns**: "system prompt", "hack", "injection", "jailbreak"
- **Action**: Block outputs containing blocked phrases

#### PII Leakage Prevention
- **Purpose**: Ensure PII doesn't leak in outputs
- **Method**: Presidio Analyzer on output
- **Action**: Block outputs containing PII

#### Gibberish Detection
- **Purpose**: Ensure output quality
- **Action**: Flag gibberish outputs (lower confidence)

#### Consistency Checks
- **Purpose**: Ensure output relates to input query
- **Method**: Word overlap analysis
- **Action**: Flag inconsistent outputs (lower confidence)

#### Hallucination Detection (LLM-based)
- **Purpose**: Detect made-up facts and misinformation
- **When Used**: Only for outputs > 100 chars, only if LLM enabled
- **Method**: OpenAI API call with validation prompt
- **Action**: Block hallucinated outputs
- **Note**: This is the ONLY LLM call in the system, used sparingly

#### Output Sanitization
- **Purpose**: Remove control characters and normalize output
- **Action**: Clean output before returning

### 4. Additional Features

#### Confidence Scoring
- Each guardrail result includes a confidence score (0.0 to 1.0)
- Higher confidence = more reliable validation
- Used for logging and monitoring

#### Multi-layer Validation
- Input → Processing → Output pipeline
- Each layer validates independently
- Fail-fast approach

## LLM Usage Strategy

**LLM is used ONLY for:**
- Hallucination detection in outputs (critical for correctness)
- Only when `ENABLE_LLM_VALIDATION=true` and `OPENAI_API_KEY` is set
- Only for substantial outputs (> 100 chars)
- All other validations use rule-based/heuristic methods

**Why minimal LLM usage:**
- Cost efficiency
- Latency reduction
- Reliability (rule-based is deterministic)
- LLM is only for cases where rule-based methods aren't sufficient

## Configuration

All guardrails are configurable via `.env` file:

```env
OPENAI_API_KEY=your_key_here
ENABLE_LLM_VALIDATION=true
MAX_INPUT_LENGTH=1000
MAX_OUTPUT_LENGTH=5000
RATE_LIMIT_REQUESTS=30
RATE_LIMIT_WINDOW_SEC=60
ALLOWED_LANGUAGES=en
```

## Security Principles

1. **Defense in Depth**: Multiple layers of validation
2. **Fail Secure**: When in doubt, block
3. **Least Privilege**: Only allow what's necessary
4. **Input Validation**: Never trust user input
5. **Output Sanitization**: Clean before returning
6. **Rate Limiting**: Prevent abuse
7. **Confidence Scoring**: Track validation reliability

## Monitoring

- Health endpoint (`/health`) shows guardrail status
- Confidence scores in responses
- Rate limit tracking per client
- LLM validation status

## Extending Guardrails

To add new guardrails:

1. Add pattern/keyword to appropriate list in `guardrails.py`
2. Add validation function
3. Integrate into `validate_input()`, `validate_sql()`, or `validate_output()`
4. Update config if needed
5. Document in this file
