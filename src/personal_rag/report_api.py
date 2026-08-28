"""Authenticated API endpoints for report-center workflows."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, TypeVar
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import Path as ApiPath
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict

from personal_rag.report_center import (
    ReportCenterError,
    ReportCenterErrorCode,
    ReportCenterService,
    ReportCompletionView,
    ReportFollowupView,
    ReportInventoryView,
    ReportQualityView,
    ReportRevision,
)

router = APIRouter(prefix="/api/reports", tags=["reports"])

ReportId = Annotated[str, ApiPath(pattern=r"^[0-9a-f]{64}$")]

_STATUS_BY_CODE = {
    ReportCenterErrorCode.INVENTORY_UNAVAILABLE: 503,
    ReportCenterErrorCode.NOT_FOUND: 404,
    ReportCenterErrorCode.INVALID: 422,
    ReportCenterErrorCode.EVIDENCE_UNAVAILABLE: 503,
    ReportCenterErrorCode.CONFIRMATION_REQUIRED: 400,
    ReportCenterErrorCode.CHANGED: 409,
    ReportCenterErrorCode.COMPLETION_BUSY: 409,
    ReportCenterErrorCode.DESTINATION_CONFLICT: 409,
    ReportCenterErrorCode.QUALITY_FAILED: 422,
    ReportCenterErrorCode.FOLLOWUP_UNAVAILABLE: 503,
    ReportCenterErrorCode.OPEN_UNAVAILABLE: 503,
    ReportCenterErrorCode.FAILED: 500,
}

T = TypeVar("T")


class CompleteReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    confirm: bool
    revision: ReportRevision


async def _require_empty_body(request: Request) -> None:
    if await request.body():
        raise HTTPException(
            status_code=422,
            detail=ReportCenterErrorCode.INVALID.value,
        )


EmptyBody = Annotated[None, Depends(_require_empty_body)]


def open_report_in_obsidian(path: Path) -> None:
    if sys.platform != "win32" or not hasattr(os, "startfile"):
        raise ReportCenterError(ReportCenterErrorCode.OPEN_UNAVAILABLE)
    uri = "obsidian://open?" + urlencode({"path": str(path)})
    try:
        os.startfile(uri)  # type: ignore[attr-defined]
    except OSError:
        raise ReportCenterError(ReportCenterErrorCode.OPEN_UNAVAILABLE) from None


def report_center_for(request: Request) -> ReportCenterService:
    settings = request.app.state.generations.current().settings
    opener = getattr(request.app.state, "report_opener", open_report_in_obsidian)
    if not callable(opener):
        raise ReportCenterError(ReportCenterErrorCode.OPEN_UNAVAILABLE)
    return ReportCenterService(settings, opener=opener)


def _call(operation: Callable[[], T]) -> T:  # noqa: UP047
    try:
        return operation()
    except ReportCenterError as error:
        code = ReportCenterErrorCode(error.code)
        raise HTTPException(
            status_code=_STATUS_BY_CODE[code],
            detail=code.value,
        ) from None
    except Exception:
        raise HTTPException(
            status_code=500,
            detail=ReportCenterErrorCode.FAILED.value,
        ) from None


async def report_validation_error_handler(
    request: Request,
    error: RequestValidationError,
) -> Response:
    if request.url.path == "/api/reports" or request.url.path.startswith(
        "/api/reports/"
    ):
        return JSONResponse(
            status_code=422,
            content={"detail": ReportCenterErrorCode.INVALID.value},
        )
    return await request_validation_exception_handler(request, error)


@router.get("")
def list_reports(request: Request) -> ReportInventoryView:
    return _call(lambda: report_center_for(request).list_reports())


@router.post("/{report_id}/quality-check")
def quality_check(
    request: Request,
    report_id: ReportId,
    _empty_body: EmptyBody,
) -> ReportQualityView:
    return _call(lambda: report_center_for(request).check_report(report_id))


@router.post("/{report_id}/complete")
def complete(
    request: Request,
    report_id: ReportId,
    payload: CompleteReportIn,
) -> ReportCompletionView:
    return _call(
        lambda: report_center_for(request).complete_report(
            report_id,
            payload.revision,
            confirm=payload.confirm,
        )
    )


@router.post("/{report_id}/followup-audit")
def followup_audit(
    request: Request,
    report_id: ReportId,
    _empty_body: EmptyBody,
) -> ReportFollowupView:
    return _call(lambda: report_center_for(request).audit_report(report_id))


@router.post("/{report_id}/open")
def open_report(
    request: Request,
    report_id: ReportId,
    _empty_body: EmptyBody,
) -> dict[str, bool]:
    _call(lambda: report_center_for(request).open_report(report_id))
    return {"opened": True}
