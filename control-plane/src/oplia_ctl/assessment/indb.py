"""In-database detail for databases registered in OPLIA_DATABASES only (read-only catalog queries over
the registry's existing connection). OPLIA never connects to a database that is not registered."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from oplia_ctl.databases.registry import DatabaseRegistry, DatabaseSpec, _scrub

SUPPORTED = ("postgres", "mysql")

_PG = {
    "schemas": "SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('pg_catalog', 'information_schema') "
               "AND nspname NOT LIKE 'pg_toast%' AND nspname NOT LIKE 'pg_temp%'",
    "tables": "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
              "WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
              "AND n.nspname NOT LIKE 'pg_toast%'",
    "routines": "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND p.prokind IN ('f', 'p')",
    "triggers": "SELECT count(*) FROM pg_trigger t WHERE NOT t.tgisinternal",
    "size_bytes": "SELECT pg_database_size(current_database())",
}


def dsn_host(dsn: str) -> str | None:
    try:
        return (urlsplit(dsn).hostname or "").lower() or None
    except ValueError:
        return None


def _pg(conn: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, sql in _PG.items():
        out[key] = int(conn.execute(sql).fetchone()[0])
    out["largest_tables"] = [
        {"table": f"{s}.{t}", "bytes": int(b)} for s, t, b in conn.execute(
            "SELECT n.nspname, c.relname, pg_total_relation_size(c.oid) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') "
            "AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%' "
            "ORDER BY 3 DESC LIMIT 5").fetchall()]
    return out


_SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
# constant SQL with bind parameters only; {col} is a fixed column name chosen below, never user input
_MY_ONE = "{col} = %s"
_MY_ALL = "{col} NOT IN (%s, %s, %s, %s)"
_MY_TABLES = ("SELECT count(DISTINCT table_schema), count(*), coalesce(sum(data_length + index_length), 0) "
              "FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND ")
_MY_ROUTINES = "SELECT count(*) FROM information_schema.routines WHERE "
_MY_TRIGGERS = "SELECT count(*) FROM information_schema.triggers WHERE "
_MY_LARGEST = ("SELECT concat(table_schema, '.', table_name), data_length + index_length "
               "FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND ")


def _mysql(conn: Any, database: str | None) -> dict[str, Any]:
    pattern, args = (_MY_ONE, (database,)) if database else (_MY_ALL, _SYSTEM_SCHEMAS)

    def where(col: str) -> str:
        return pattern.format(col=col)

    with conn.cursor() as cur:
        cur.execute(_MY_TABLES + where("table_schema"), args)
        schemas, tables, size = cur.fetchone()
        cur.execute(_MY_ROUTINES + where("routine_schema"), args)
        routines = cur.fetchone()[0]
        cur.execute(_MY_TRIGGERS + where("trigger_schema"), args)
        triggers = cur.fetchone()[0]
        cur.execute(_MY_LARGEST + where("table_schema") + " ORDER BY 2 DESC LIMIT 5", args)
        largest = [{"table": str(t), "bytes": int(b or 0)} for t, b in cur.fetchall()]
    return {"schemas": int(schemas), "tables": int(tables), "routines": int(routines), "triggers": int(triggers),
            "size_bytes": int(size), "largest_tables": largest}


def collect(registry: DatabaseRegistry, spec: DatabaseSpec) -> dict[str, Any]:
    """Catalog detail for one registered database; errors are returned (scrubbed), never raised."""
    if spec.engine not in SUPPORTED:
        return {"collected": False, "reason": f"in-database detail is collected for {', '.join(SUPPORTED)} only"}
    dsn = ""
    try:
        dsn = registry.dsn(spec)
        conn, _ = registry.connect(spec)
        try:
            detail = _pg(conn) if spec.engine == "postgres" else _mysql(conn, spec.database)
        finally:
            conn.close()
        return {"collected": True, **detail}
    except Exception as exc:
        return {"collected": False, "error": _scrub(f"{type(exc).__name__}: {exc}", dsn)}


__all__ = ["SUPPORTED", "collect", "dsn_host"]
