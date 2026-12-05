from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from ctfte import __version__
from ctfte.api.deps import get_session
from ctfte.errors import CTFTEError

router = APIRouter(tags=["health"])


class _NotReady(CTFTEError):
    code = "not_ready"
    status_code = 503


@router.get("/health/live")
def live() -> dict:
    return {"status": "ok", "version": __version__}


@router.get("/health/ready")
def ready(session: Session = Depends(get_session)) -> dict:
    try:
        session.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        raise _NotReady("database unavailable") from exc
    return {"status": "ready"}
