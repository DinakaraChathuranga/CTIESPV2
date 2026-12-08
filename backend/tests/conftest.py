"""
Test fixtures.

Tests run against a real PostgreSQL database with the pgvector extension
(cascades, JSON and vector columns behave differently on SQLite). Point
TEST_DATABASE_URL at a throwaway database, for example:

    docker run -d --name cti_test_pg -e POSTGRES_USER=cti -e POSTGRES_PASSWORD=cti \
        -e POSTGRES_DB=ctitest -p 5433:5432 pgvector/pgvector:pg16
    TEST_DATABASE_URL=postgresql+asyncpg://cti:cti@localhost:5433/ctitest pytest

Inside the compose stack:  make test
All tables in that database are dropped and recreated.
"""
import os
import sys
import types

TEST_DB = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+asyncpg://cti:cti@localhost:5433/ctitest"
)
os.environ["DATABASE_URL"] = TEST_DB
os.environ.setdefault("JWT_SECRET", "test-secret")
os.environ.setdefault("REDIS_URL", "redis://localhost:6399/0")
os.environ.setdefault("OPENAI_API_KEY", "")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The embedding model is heavy and not needed for API tests.
if "sentence_transformers" not in sys.modules:
    try:
        import sentence_transformers  # noqa: F401
    except Exception:
        stub = types.ModuleType("sentence_transformers")

        class SentenceTransformer:  # pragma: no cover - stub
            def __init__(self, *a, **k):
                raise RuntimeError("sentence_transformers not installed in test env")

        stub.SentenceTransformer = SentenceTransformer
        sys.modules["sentence_transformers"] = stub

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine, AsyncSession
from sqlalchemy.pool import NullPool

import core.database as dbmod
from core.database import Base
from models import db_models as M  # noqa: F401  (register models)

# NullPool: each test gets its own event loop, so pooled connections can't be reused.
_engine = create_async_engine(TEST_DB, poolclass=NullPool)
_Session = async_sessionmaker(_engine, class_=AsyncSession, expire_on_commit=False)
dbmod.engine = _engine
dbmod.AsyncSessionLocal = _Session

_schema_ready = False


@pytest_asyncio.fixture(autouse=True)
async def _db_schema():
    global _schema_ready
    async with _engine.begin() as conn:
        if not _schema_ready:
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
            _schema_ready = True
        else:
            names = ", ".join(t.name for t in Base.metadata.sorted_tables)
            await conn.execute(text(f"TRUNCATE {names} CASCADE"))
    from services.matching.exclusions import invalidate_cache
    invalidate_cache()
    yield


@pytest_asyncio.fixture
async def db():
    async with _Session() as session:
        yield session


@pytest.fixture(autouse=True)
def _no_celery(monkeypatch):
    """Never hit a real broker: record .delay() calls instead."""
    import workers.tasks as tasks

    calls = []

    class _Res:
        id = "test-task"

    for name in dir(tasks):
        obj = getattr(tasks, name)
        if hasattr(obj, "delay") and hasattr(obj, "apply_async"):
            monkeypatch.setattr(obj, "delay", lambda *a, _n=name, **k: calls.append((_n, a, k)) or _Res())
    return calls


async def _make_user(role: str, username: str):
    from api.auth import hash_password, create_access_token

    async with _Session() as s:
        s.add(M.User(username=username, hashed_password=hash_password("password123"), role=role))
        await s.commit()
    return create_access_token(username, role)


@pytest_asyncio.fixture
async def admin_client():
    from main import app

    token = await _make_user("security_admin", "admin")
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as c:
        yield c


@pytest_asyncio.fixture
async def reader_client():
    from main import app

    token = await _make_user("security_reader", "reader")
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as c:
        yield c
