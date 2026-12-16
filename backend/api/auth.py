import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from jose import jwt
from pydantic import BaseModel

from config import settings

logger = logging.getLogger(__name__)
router = APIRouter()

router = APIRouter()


class TokenRequest(BaseModel):
    app_secret: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class OAuthInitResponse(BaseModel):
    auth_url: str
    state: str


class OAuthCallbackResponse(BaseModel):
    success: bool
    email: Optional[str] = None
    error: Optional[str] = None


@router.post("/token", response_model=TokenResponse)
async def generate_token(request: TokenRequest) -> TokenResponse:
    if not secrets.compare_digest(request.app_secret, settings.api_token):
        logger.warning("Invalid app secret received")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid app secret",
        )
    
    expires_delta = timedelta(minutes=settings.token_expire_minutes)
    expire = datetime.now(timezone.utc) + expires_delta
    
    token_data = {
        "sub": "frontend",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    
    access_token = jwt.encode(
        token_data,
        settings.secret_key,
        algorithm="HS256",
    )
    
    logger.info("Generated API token, expires in %d minutes", settings.token_expire_minutes)
    
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.token_expire_minutes * 60,
    )


@router.post("/oauth/gmail/init", response_model=OAuthInitResponse)
async def init_gmail_oauth() -> OAuthInitResponse:
    if not settings.gmail_client_id:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gmail OAuth not configured. Set GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET.",
        )
    
    state = secrets.token_urlsafe(32)
    
    from storage.database import save_oauth_state
    await save_oauth_state(state)
    
    params = {
        "client_id": settings.gmail_client_id,
        "redirect_uri": settings.gmail_redirect_uri,
        "response_type": "code",
        "scope": "https://mail.google.com/ https://www.googleapis.com/auth/drive.file openid email profile",
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    
    auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"
    
    logger.info("Initiated Gmail OAuth flow")
    return OAuthInitResponse(auth_url=auth_url, state=state)


@router.get("/oauth/gmail/callback")
async def gmail_oauth_callback(
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
):
    frontend_url = settings.frontend_url
    
    if error:
        logger.warning("OAuth error: %s", error)
        return RedirectResponse(url=f"{frontend_url}?auth_error={error}")
    
    if not code or not state:
        return RedirectResponse(url=f"{frontend_url}?auth_error=missing_parameters")
    
    from storage.database import get_and_delete_oauth_state
    if not await get_and_delete_oauth_state(state):
        logger.warning("Invalid or expired OAuth state received")
        return RedirectResponse(url=f"{frontend_url}?auth_error=invalid_state")
    
    import httpx
    
    try:
        async with httpx.AsyncClient() as client:
            token_response = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": settings.gmail_client_id,
                    "client_secret": settings.gmail_client_secret,
                    "code": code,
                    "grant_type": "authorization_code",
                    "redirect_uri": settings.gmail_redirect_uri,
                },
            )
            
            if token_response.status_code != 200:
                logger.error("Token exchange failed: %s", token_response.text)
                return RedirectResponse(url=f"{frontend_url}?auth_error=token_exchange_failed")
            
            tokens = token_response.json()
            
            userinfo_response = await client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {tokens['access_token']}"},
            )
            
            if userinfo_response.status_code == 200:
                userinfo = userinfo_response.json()
                email = userinfo.get("email")
            else:
                email = None
            
            from storage.database import store_oauth_tokens
            await store_oauth_tokens(
                email=email or "unknown",
                access_token=tokens["access_token"],
                refresh_token=tokens.get("refresh_token"),
                expires_in=tokens.get("expires_in", 3600),
            )
            
            logger.info("Gmail OAuth completed for %s", email)
            return RedirectResponse(url=f"{frontend_url}?auth_success=true")
            
    except Exception as e:
        logger.exception("OAuth callback error: %s", e)
        return RedirectResponse(url=f"{frontend_url}?auth_error={str(e)}")


@router.get("/status")
async def auth_status():
    from storage.database import get_stored_accounts
    
    accounts = await get_stored_accounts()
    
    def detect_provider(email: str) -> str:
        if "@yahoo" in email.lower():
            return "yahoo"
        elif "@gmail" in email.lower() or "@googlemail" in email.lower():
            return "gmail"
        return "unknown"
    
    return {
        "authenticated": len(accounts) > 0,
        "accounts": [
            {
                "email": acc["email"],
                "provider": acc.get("provider") or detect_provider(acc["email"]),
                "connected_at": acc["connected_at"],
            }
            for acc in accounts
        ],
    }


@router.post("/oauth/yahoo/init", response_model=OAuthInitResponse)
async def init_yahoo_oauth() -> OAuthInitResponse:
    if not settings.yahoo_client_id:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Yahoo OAuth not configured. Set YAHOO_CLIENT_ID and YAHOO_CLIENT_SECRET.",
        )
    
    state = secrets.token_urlsafe(32)
    state = secrets.token_urlsafe(32)
    
    from storage.database import save_oauth_state
    await save_oauth_state(state)
    
    params = {
        "client_id": settings.yahoo_client_id,
        "redirect_uri": settings.yahoo_redirect_uri,
        "response_type": "code",
        "scope": "openid mail-r mail-w",
        "state": state,
    }
    
    auth_url = f"https://api.login.yahoo.com/oauth2/request_auth?{urlencode(params)}"
    
    logger.info("Initiated Yahoo OAuth flow")
    return OAuthInitResponse(auth_url=auth_url, state=state)


@router.get("/oauth/yahoo/callback")
async def yahoo_oauth_callback(
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
):
    frontend_url = settings.frontend_url
    
    if error:
        logger.warning("Yahoo OAuth error: %s", error)
        return RedirectResponse(url=f"{frontend_url}?auth_error={error}")
    
    if not code or not state:
        return RedirectResponse(url=f"{frontend_url}?auth_error=missing_parameters")
    
    from storage.database import get_and_delete_oauth_state
    if not await get_and_delete_oauth_state(state):
        logger.warning("Invalid or expired Yahoo OAuth state received")
        return RedirectResponse(url=f"{frontend_url}?auth_error=invalid_state")
    
    import httpx
    import base64
    
    try:
        credentials = base64.b64encode(
            f"{settings.yahoo_client_id}:{settings.yahoo_client_secret}".encode()
        ).decode()
        
        async with httpx.AsyncClient() as client:
            token_response = await client.post(
                "https://api.login.yahoo.com/oauth2/get_token",
                headers={
                    "Authorization": f"Basic {credentials}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings.yahoo_redirect_uri,
                },
            )
            
            if token_response.status_code != 200:
                logger.error("Yahoo token exchange failed: %s", token_response.text)
                return RedirectResponse(url=f"{frontend_url}?auth_error=token_exchange_failed")
            
            tokens = token_response.json()
            
            userinfo_response = await client.get(
                "https://api.login.yahoo.com/openid/v1/userinfo",
                headers={"Authorization": f"Bearer {tokens['access_token']}"},
            )
            
            if userinfo_response.status_code == 200:
                userinfo = userinfo_response.json()
                email = userinfo.get("email")
            else:
                email = None
            
            from storage.database import store_oauth_tokens
            await store_oauth_tokens(
                email=email or "unknown",
                access_token=tokens["access_token"],
                refresh_token=tokens.get("refresh_token"),
                expires_in=tokens.get("expires_in", 3600),
                provider="yahoo",
            )
            
            logger.info("Yahoo OAuth completed for %s", email)
            return RedirectResponse(url=f"{frontend_url}?auth_success=true")
            
    except Exception as e:
        logger.exception("Yahoo OAuth callback error: %s", e)
        return RedirectResponse(url=f"{frontend_url}?auth_error={str(e)}")


@router.post("/demo-login")
async def demo_login(request: TokenRequest):
    """Register a local sandbox account in dev mode when OAuth credentials are not configured."""
    if os.environ.get("QUMAIL_DEV_MODE", "0") != "1":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo sandbox login is only available when QUMAIL_DEV_MODE=1",
        )
    if not secrets.compare_digest(request.app_secret, settings.api_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid app secret",
        )

    from storage.database import store_oauth_tokens
    await store_oauth_tokens(
        email="analyst@qumail.local",
        access_token="local-sandbox-token",
        refresh_token=None,
        expires_in=86400 * 30,
        provider="local",
    )
    logger.info("Local sandbox session initialized for analyst@qumail.local")
    return {"success": True, "email": "analyst@qumail.local", "provider": "local"}




