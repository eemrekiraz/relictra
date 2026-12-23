from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .ai import router as ai_router
from .api import Services, describe, router
from .compare import router as compare_router
from .config import Settings
from .errors import AppError
from .investigate import router as investigate_router
from .reports import router as reports_router

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)


def error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"code": code, "message": message}, status_code=status)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.services = Services(settings)
        app.state.services.start()
        yield
        app.state.services.stop()

    # The interactive docs load scripts from a CDN, which a local-first tool must not do.
    app = FastAPI(
        title="RELICTRA", version=__version__, lifespan=lifespan,
        docs_url=None, redoc_url=None, openapi_url="/api/openapi.json",
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin and request.method not in ("GET", "HEAD", "OPTIONS"):
            same = urlsplit(origin).netloc == request.headers.get("host")
            if not same and origin not in settings.allowed_origins:
                return error_response(
                    403, "foreign_origin", "Requests from other sites are refused."
                )
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    @app.exception_handler(AppError)
    async def app_error(_, error: AppError):
        return error_response(error.status, error.code, error.message)

    @app.exception_handler(RequestValidationError)
    async def invalid(_, error: RequestValidationError):
        return error_response(422, "invalid", describe(error.errors()))

    @app.exception_handler(HTTPException)
    async def http_error(_, error: HTTPException):
        return error_response(error.status_code, "http_error", str(error.detail))

    app.include_router(router)
    app.include_router(investigate_router)
    app.include_router(ai_router)
    app.include_router(reports_router)
    app.include_router(compare_router)

    dist = settings.frontend_dist.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def interface(path: str):
        if path == "api" or path.startswith("api/"):
            raise AppError(404, "not_found", "There is no such endpoint.")
        file = (dist / path).resolve()
        if path and file.is_relative_to(dist) and file.is_file():
            return FileResponse(file, headers={"Cache-Control": "no-cache"})
        index = dist / "index.html"
        if not index.is_file():
            raise AppError(404, "no_interface", "The interface is not built. See README.md.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app
