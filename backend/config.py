import os
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def cors_origins(value: str) -> list[str]:
    origins = [item.strip().rstrip("/") for item in value.split(",") if item.strip()]
    for origin in origins:
        parts = urlsplit(origin)
        if (
            origin == "*"
            or parts.scheme not in {"http", "https"}
            or not parts.netloc
            or parts.path
            or parts.query
            or parts.fragment
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError("CORS_ORIGINS must contain exact HTTP(S) origins without paths or wildcards.")
    return origins


CORS_ORIGINS = cors_origins(env("CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"))


def project_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


DATABASE_PATH = project_path(env("DATABASE_PATH", "backend/phishguard.db"))
MODEL_DIR = project_path(env("PHISHGUARD_MODEL_DIR", "models"))
API_KEY = env("PHISHGUARD_API_KEY")
