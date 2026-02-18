
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from guardrails import validate_input, validate_sql, validate_output, sanitize_output
from models import QueryRequest, QueryResponse, SQLRequest, SQLResponse

app = FastAPI(title="Guardrails API", version="2.0.0")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/query", response_model=QueryResponse)
async def process_query(
        req: QueryRequest,
        x_client_id: str = Header(default="default", alias="X-Client-ID")
):
    """Process query with comprehensive guardrails."""
    # Input guardrails
    in_result = validate_input(req.query, client_id=x_client_id)
    if not in_result.passed:
        return QueryResponse(
            success=False,
            result="",
            message=f"I am unable to service your request. {in_result.message}"
        )

    # Process (replace with your agent logic)
    result = f"Processed: {req.query}"

    # Output guardrails
    out_result = validate_output(result, input_query=req.query)
    if not out_result.passed:
        return QueryResponse(
            success=False,
            result="",
            message=f"I am unable to service your request. {out_result.message}"
        )

    # Sanitize output
    result = sanitize_output(result)

    return QueryResponse(
        success=True,
        result=result,
        message=f"Confidence: {out_result.confidence:.2f}"
    )


@app.post("/sql/validate", response_model=SQLResponse)
async def validate_sql_query(req: SQLRequest):
    """Validate SQL query with comprehensive guardrails."""
    result = validate_sql(req.sql)
    return SQLResponse(
        success=result.passed,
        message=result.message or
            (f"SQL is safe (confidence: {result.confidence:.2f})" if result.passed else "SQL blocked")
    )


@app.get("/health")
async def health():
    """Health check."""
    from guardrails import ENABLE_LLM, OPENAI_API_KEY
    return {
        "status": "ok",
        "guardrails": {
            "input": "enabled",
            "sql": "enabled",
            "output": "enabled",
            "rate_limiting": "enabled",
            "llm_validation": "enabled" if (ENABLE_LLM and OPENAI_API_KEY) else "disabled"
        }
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
