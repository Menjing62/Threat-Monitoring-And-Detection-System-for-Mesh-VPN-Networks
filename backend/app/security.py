"""API-key check shared by every endpoint that agents write to."""
from fastapi import Header, HTTPException

from . import config


def require_api_key(x_api_key: str = Header(default="")):
    """Reject requests from anything that is not one of our agents."""
    if x_api_key != config.API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
