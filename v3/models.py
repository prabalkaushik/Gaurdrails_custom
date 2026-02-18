"""Pydantic models for API requests/responses."""

from typing import Optional
from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000)


class QueryResponse(BaseModel):
    success: bool
    result: str
    message: Optional[str] = None


class SQLRequest(BaseModel):
    sql: str = Field(..., min_length=1)


class SQLResponse(BaseModel):
    success: bool
    message: str
