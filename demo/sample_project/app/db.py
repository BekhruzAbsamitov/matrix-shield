"""Database access."""
import time

from app import settings


def connect(url=settings.DB_URL):
    raise ConnectionError(f"cannot reach {url}")  # stand-in for a real driver


def connect_with_retry():
    """Try to connect, retrying on failure."""
    for attempt in range(settings.MAX_RETRIES):
        try:
            return connect()
        except ConnectionError:
            time.sleep(1)
    return None
