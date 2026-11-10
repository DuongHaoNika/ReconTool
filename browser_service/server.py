import asyncio
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from playwright.async_api import async_playwright
from pydantic import BaseModel, Field

from app.policy import Program, Scope, ScopeProxy

lock = asyncio.Lock()


@asynccontextmanager
async def lifespan(app):
    async with async_playwright() as p:
        app.state.playwright = p
        yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)


class Capture(BaseModel):
    url: str = Field(max_length=4000)
    scope: Program
    hosts: list[str] = Field(max_length=2000)


@app.get('/health')
def health():
    return {'status': 'ok'}


@app.post('/capture')
async def capture(body: Capture, request: Request):
    if not secrets.compare_digest(request.headers.get('X-Browser-Token', ''), os.getenv('BROWSER_TOKEN', 'recon-internal')):
        raise HTTPException(401)
    scope = Scope(body.scope.model_dump())
    url = scope.url(body.url)
    if not url:
        raise HTTPException(422, 'URL outside scope')
    async with lock, ScopeProxy(scope, body.hosts) as proxy:
        browser = await app.state.playwright.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH', '/usr/bin/chromium'), proxy={'server': proxy.url}, headless=True, args=['--disable-quic', '--disable-background-networking'])
        try:
            context = await browser.new_context(viewport={'width': 1366, 'height': 900}, service_workers='block', accept_downloads=False, extra_http_headers=scope.headers)
            page = await context.new_page()
            from urllib.parse import urlsplit
            pacing = asyncio.Lock()
            async def route_request(route):
                if not scope.url(route.request.url) or urlsplit(route.request.url).hostname not in body.hosts or route.request.method not in ('GET', 'HEAD', 'OPTIONS'):
                    await route.abort()
                    return
                async with pacing:
                    await asyncio.sleep(1 / scope.rate)
                    await route.continue_()
            await context.route('**/*', route_request)
            await page.route_web_socket('**/*', lambda ws: ws.close())
            async def shoot():
                await page.goto(url, wait_until='domcontentloaded', timeout=18000)
                return await page.screenshot(full_page=False, timeout=10000)
            shot = asyncio.create_task(shoot())
            try:
                while not shot.done():
                    await asyncio.wait({shot}, timeout=.5)
                    if hasattr(request, 'is_disconnected') and await request.is_disconnected():
                        raise HTTPException(499, 'Client disconnected')
                result = await shot
            finally:
                if not shot.done():
                    shot.cancel()
                await asyncio.gather(shot, return_exceptions=True)
            return Response(result, media_type='image/png')
        except Exception as exc:
            raise HTTPException(502, type(exc).__name__)
        finally:
            await browser.close()
