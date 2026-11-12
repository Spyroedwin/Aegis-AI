"""Idempotent, dependency-free schema upgrades (SQLite + Postgres).

Base.metadata.create_all() never alters existing tables, so new nullable
columns are added here at startup instead of requiring a manual migration.
"""
import logging
from sqlalchemy import inspect, text

log = logging.getLogger("aegis.migrate")

# table -> {column: sql type}
ADDITIVE_COLUMNS = {
    "hitl_actions": {"context": "TEXT"},
    "alerts": {"proto": "VARCHAR", "signature_id": "INTEGER", "disposition": "VARCHAR", "disposition_by": "VARCHAR"},
    "signatures": {"sid": "INTEGER", "version": "INTEGER", "origin": "VARCHAR", "rule_sha256": "VARCHAR",
                   "incident_id": "INTEGER", "validation": "TEXT", "provenance": "TEXT", "approved_by": "VARCHAR",
                   "deployed_at": "TIMESTAMP", "rolled_back_at": "TIMESTAMP", "status_reason": "VARCHAR"},
}


async def ensure_schema(engine, Base):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        def _missing(sync_conn):
            insp = inspect(sync_conn)
            out = []
            for table, cols in ADDITIVE_COLUMNS.items():
                if not insp.has_table(table):
                    continue
                have = {c["name"] for c in insp.get_columns(table)}
                out += [(table, c, t) for c, t in cols.items() if c not in have]
            return out

        for table, col, typ in await conn.run_sync(_missing):
            await conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {col} {typ}'))
            log.info("added column %s.%s", table, col)
