"""Stored assessment runs and the databases each run found (written by the assessment, read by the API)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from oplia_ctl.db import Base


class AssessmentRunRow(Base):
    __tablename__ = "db_assessment_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    triggered_by: Mapped[str] = mapped_column(String(256))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    databases_found: Mapped[int] = mapped_column(Integer, default=0)
    findings_high: Mapped[int] = mapped_column(Integer, default=0)
    findings_medium: Mapped[int] = mapped_column(Integer, default=0)
    source_errors_json: Mapped[str] = mapped_column(Text, default="[]")


class AssessmentAssetRow(Base):
    __tablename__ = "db_assessment_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    cloud: Mapped[str] = mapped_column(String(8), index=True)
    scope: Mapped[str] = mapped_column(String(256))
    region: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(1024))
    name: Mapped[str] = mapped_column(String(512))
    engine: Mapped[str] = mapped_column(String(64))
    max_severity: Mapped[str] = mapped_column(String(8), index=True)
    asset_json: Mapped[str] = mapped_column(Text)
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
