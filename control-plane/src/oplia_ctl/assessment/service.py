"""Run an assessment (read-only), store it, and serve it to the API and the console."""

from __future__ import annotations

import csv
import io
import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from oplia_ctl.assessment.collect import DbAsset
from oplia_ctl.assessment.indb import collect as collect_in_db
from oplia_ctl.assessment.indb import dsn_host
from oplia_ctl.assessment.models import AssessmentAssetRow, AssessmentRunRow
from oplia_ctl.assessment.rules import SEVERITIES, evaluate, max_severity
from oplia_ctl.databases.registry import DatabaseRegistry
from oplia_ctl.db import session_scope

log = logging.getLogger("oplia.assessment")

CSV_COLUMNS = ("cloud", "scope", "region", "kind", "name", "engine", "engine_version", "size", "storage_gb",
               "max_severity", "high", "medium", "low", "info", "cross_region_copy", "support_status",
               "rules", "resource_id")


class Collector(Protocol):
    name: str

    def list_databases(self) -> Any: ...


def _utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)).isoformat()


class AssessmentService:
    def __init__(self, sf: sessionmaker[Session], collectors: list[Collector],
                 registry: DatabaseRegistry | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._sf = sf
        self._collectors = collectors
        self._registry = registry
        self._clock = clock

    def reconfigure(self, collectors: list[Collector], registry: DatabaseRegistry | None) -> None:
        """New cloud scope or database list (saved on the Connect screen), used from the next run."""
        self._collectors = list(collectors)
        self._registry = registry

    @property
    def configured(self) -> bool:
        return bool(self._collectors) or self._registry is not None

    def sources(self) -> list[str]:
        out = [c.name for c in self._collectors]
        if self._registry is not None:
            out.append("registered databases")
        return out

    def discover(self) -> dict[str, Any]:
        """List the databases in the connected clouds (read-only, nothing stored): the Connect screen's
        "Discovered in your clouds"."""
        assets: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for c in self._collectors:
            try:
                assets.extend(a.to_dict() for a in c.list_databases())
            except Exception as exc:   # one cloud failing must not hide the others
                log.exception("discovery source %s failed", c.name)
                errors.append({"source": c.name, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
        return {"sources": [c.name for c in self._collectors], "assets": assets, "errors": errors}

    def run(self, *, triggered_by: str) -> dict[str, Any]:
        run_id = str(uuid.uuid4())
        started = self._clock()
        errors: list[dict[str, str]] = []
        assets: list[DbAsset] = []
        for c in self._collectors:
            try:
                assets.extend(c.list_databases())
            except Exception as exc:   # one cloud failing must not stop the others
                log.exception("assessment source %s failed", c.name)
                errors.append({"source": c.name, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
        self._attach_registered(assets, errors)
        rows: list[AssessmentAssetRow] = []
        high = medium = 0
        for a in assets:
            d = a.to_dict()
            findings = evaluate(d)
            high += sum(1 for f in findings if f["severity"] == "high")
            medium += sum(1 for f in findings if f["severity"] == "medium")
            rows.append(AssessmentAssetRow(
                id=str(uuid.uuid4()), run_id=run_id, cloud=a.cloud, scope=a.scope[:256], region=a.region[:64],
                kind=a.kind[:64], resource_id=a.resource_id[:1024], name=a.name[:512], engine=a.engine[:64],
                max_severity=max_severity(findings), asset_json=json.dumps(d, default=str),
                findings_json=json.dumps(findings, default=str)))
        with session_scope(self._sf) as s:
            s.add(AssessmentRunRow(id=run_id, triggered_by=triggered_by[:256], started_at=started,
                                   finished_at=self._clock(), databases_found=len(rows), findings_high=high,
                                   findings_medium=medium, source_errors_json=json.dumps(errors)))
            s.add_all(rows)
        return {"id": run_id, "databases_found": len(rows), "findings_high": high, "findings_medium": medium,
                "source_errors": errors}

    def _attach_registered(self, assets: list[DbAsset], errors: list[dict[str, str]]) -> None:
        """In-database detail for registered AWS/Azure databases; matched to a discovered asset by host."""
        if self._registry is None:
            return
        by_host = {(a.endpoint or "").lower(): a for a in assets if a.endpoint}
        for spec in self._registry.specs.values():
            if spec.cloud not in ("aws", "azure"):
                continue
            try:
                host = dsn_host(self._registry.dsn(spec))
            except Exception as exc:
                errors.append({"source": f"registered:{spec.name}", "error": f"DSN secret: {type(exc).__name__}"})
                continue
            detail = {"registered_name": spec.name, **collect_in_db(self._registry, spec)}
            target = by_host.get(host or "")
            if target is not None:
                target.in_database = detail
                continue
            assets.append(DbAsset(cloud=spec.cloud, scope="registered", region="", kind="registered",
                                  resource_id=f"oplia:database:{spec.name}", name=spec.name, engine=spec.engine,
                                  endpoint=host, support={"status": "not_assessed"}, in_database=detail,
                                  notes=["Registered in OPLIA_DATABASES; no discovered cloud resource has this host"]))

    # ------------------------------------------------------------------ reads
    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        q = select(AssessmentRunRow).order_by(AssessmentRunRow.started_at.desc()).limit(max(1, min(limit, 200)))
        with session_scope(self._sf) as s:
            return [{"id": r.id, "triggered_by": r.triggered_by, "started_at": _utc(r.started_at),
                     "finished_at": _utc(r.finished_at), "databases_found": r.databases_found,
                     "findings_high": r.findings_high, "findings_medium": r.findings_medium,
                     "source_errors": json.loads(r.source_errors_json)} for r in s.execute(q).scalars()]

    def _run_id(self, run_id: str | None) -> str | None:
        if run_id:
            return run_id
        runs = self.list_runs(1)
        return runs[0]["id"] if runs else None

    def list_assets(self, *, run_id: str | None = None, cloud: str | None = None,
                    severity: str | None = None) -> list[dict[str, Any]]:
        rid = self._run_id(run_id)
        if rid is None:
            return []
        q = select(AssessmentAssetRow).where(AssessmentAssetRow.run_id == rid)
        if cloud:
            q = q.where(AssessmentAssetRow.cloud == cloud)
        if severity:
            if severity not in SEVERITIES:
                raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
            q = q.where(AssessmentAssetRow.max_severity.in_(SEVERITIES[: SEVERITIES.index(severity) + 1]))
        rank = {s: i for i, s in enumerate((*SEVERITIES, "none"))}
        with session_scope(self._sf) as s:
            rows = [self._summary(r) for r in s.execute(q).scalars()]
        return sorted(rows, key=lambda r: (rank.get(r["max_severity"], 9), r["cloud"], r["name"]))

    @staticmethod
    def _summary(r: AssessmentAssetRow) -> dict[str, Any]:
        a = json.loads(r.asset_json)
        f = json.loads(r.findings_json)
        counts = {s: sum(1 for x in f if x["severity"] == s) for s in SEVERITIES}
        return {"id": r.id, "run_id": r.run_id, "cloud": r.cloud, "scope": r.scope, "region": r.region,
                "kind": r.kind, "name": r.name, "engine": r.engine, "engine_version": a.get("engine_version"),
                "size": a.get("size"), "storage_gb": a.get("storage_gb"), "max_severity": r.max_severity,
                "counts": counts, "cross_region_copy": a.get("cross_region_copy"),
                "support_status": (a.get("support") or {}).get("status"), "resource_id": r.resource_id,
                "has_in_database": a.get("in_database") is not None}

    def get_asset(self, asset_id: str) -> dict[str, Any] | None:
        with session_scope(self._sf) as s:
            r = s.get(AssessmentAssetRow, asset_id)
            if r is None:
                return None
            return {**self._summary(r), "asset": json.loads(r.asset_json), "findings": json.loads(r.findings_json)}

    def export_csv(self, *, run_id: str | None = None, cloud: str | None = None,
                   severity: str | None = None) -> str:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(CSV_COLUMNS)
        for a in self.list_assets(run_id=run_id, cloud=cloud, severity=severity):
            full = self.get_asset(a["id"]) or {}
            rules = ";".join(f"{x['severity']}:{x['rule']}" for x in full.get("findings", []))
            w.writerow([_cell(v) for v in (
                a["cloud"], a["scope"], a["region"], a["kind"], a["name"], a["engine"], a["engine_version"],
                a["size"], a["storage_gb"], a["max_severity"], a["counts"]["high"], a["counts"]["medium"],
                a["counts"]["low"], a["counts"]["info"], a["cross_region_copy"], a["support_status"], rules,
                a["resource_id"])])
        return buf.getvalue()


def _cell(v: Any) -> str:
    s = "" if v is None else str(v)
    # a spreadsheet would run a cell that starts with = + - @ as a formula (CSV injection)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


def main() -> None:  # pragma: no cover - process wiring, exercised in deployment
    from oplia_ctl.assessment.collect import AwsDbCollector, AzureDbCollector
    from oplia_ctl.config import get_settings
    from oplia_ctl.databases.config import DatabaseSettings
    from oplia_ctl.db import Base, make_engine, make_session_factory
    from oplia_ctl.finops.config import FinOpsSettings
    from oplia_ctl.safety import SafetyGate
    from oplia_ctl.secrets import build_secret_provider

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    settings.assert_production_safe()
    engine = make_engine(settings.database_url)
    if settings.environment == "dev":
        Base.metadata.create_all(engine)
    sf = make_session_factory(engine)
    svc = build_service(sf, FinOpsSettings(), DatabaseSettings(), build_secret_provider(settings.secret_provider),
                        AwsDbCollector, AzureDbCollector)
    if not svc.configured:
        raise SystemExit("configure OPLIA_FINOPS_AWS_REGIONS and/or OPLIA_FINOPS_AZURE_SUBSCRIPTIONS "
                         "(or OPLIA_DATABASES for registered databases)")
    report = svc.run(triggered_by="scheduler")
    SafetyGate(sf).record_event(actor="scheduler", event="db_assessment_run",
                                detail={k: report[k] for k in ("id", "databases_found", "findings_high",
                                                               "findings_medium")} |
                                {"source_errors": len(report["source_errors"])})
    print(json.dumps(report, indent=2))
    if report["source_errors"]:
        raise SystemExit(2)


def build_collectors(finops_cfg: Any, aws_cls: Any, azure_cls: Any) -> list[Collector]:
    collectors: list[Collector] = []
    if finops_cfg.aws_regions:
        collectors.append(aws_cls(list(finops_cfg.aws_regions)))
    if finops_cfg.azure_subscriptions:
        collectors.append(azure_cls(list(finops_cfg.azure_subscriptions)))
    return collectors


def build_service(sf: sessionmaker[Session], finops_cfg: Any, db_cfg: Any, secrets: Any,
                  aws_cls: Any, azure_cls: Any, registry: DatabaseRegistry | None = None) -> AssessmentService:
    if registry is None and db_cfg.databases:
        registry = DatabaseRegistry(db_cfg.databases, secrets, sf)
    return AssessmentService(sf, build_collectors(finops_cfg, aws_cls, azure_cls),
                             registry if registry is not None and registry.specs else None)


__all__ = ["CSV_COLUMNS", "AssessmentService", "build_collectors", "build_service", "main"]
