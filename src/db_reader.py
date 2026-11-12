from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .verifier import check_sql_is_safe_select

logger = logging.getLogger("dist_connector.db")


def log_executed_sql(state_dir: Path, dataset_name: str, sql: str) -> None:
    """
    Записывает полный текст выполняемого SQL-запроса в локальный аудит-лог на VM партнера,
    чтобы ИТ-специалист дистрибьютора в любой момент мог проверить, что запрашиваются только товары CBG.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    audit_file = state_dir / "executed_sql_audit.log"
    ts = datetime.now(timezone.utc).isoformat()
    entry = f"[{ts}] dataset={dataset_name}\n{sql.strip()}\n{'-' * 80}\n"
    with audit_file.open("a", encoding="utf-8") as f:
        f.write(entry)
    logger.info("Выполняется проверенный SELECT для [%s]:\n%s", dataset_name, sql.strip())


def fetch_mssql_rows(
    *,
    host: str,
    port: int,
    database: str,
    user: str,
    password: str,
    sql: str,
) -> list[dict[str, Any]]:
    import pymssql  # type: ignore[import-untyped]

    conn = pymssql.connect(
        server=host,
        port=port,
        user=user,
        password=password,
        database=database,
        login_timeout=15,
        timeout=300,
        as_dict=True,
    )
    try:
        with conn.cursor(as_dict=True) as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
            cur.execute("SET LOCK_TIMEOUT 30000")
            cur.execute(sql)
            rows: list[dict[str, Any]] = cur.fetchall()
            return rows
    finally:
        conn.close()


def fetch_postgres_rows(
    *,
    host: str,
    port: int,
    database: str,
    user: str,
    password: str,
    sql: str,
) -> list[dict[str, Any]]:
    import psycopg
    from psycopg.rows import dict_row

    conn = psycopg.connect(
        host=host,
        port=port,
        dbname=database,
        user=user,
        password=password,
        connect_timeout=15,
        row_factory=dict_row,
         autocommit=True,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SET default_transaction_read_only = on")
            cur.execute("SET statement_timeout = '300s'")
            cur.execute(sql)
            rows: list[dict[str, Any]] = list(cur.fetchall())
            return rows
    finally:
        conn.close()


def execute_dataset_to_parquet(
    *,
    dataset_name: str,
    sql: str,
    db_engine: str,
    db_host: str,
    db_port: int,
    db_name: str,
    db_user: str,
    db_password: str,
    state_dir: Path,
) -> tuple[bytes, int]:
    """
    Повторно проверяет финальный SQL через SQL-guard, записывает его в локальный аудит-лог,
    выполняет в режиме Read-Only и упаковывает результат в сжатый Parquet (ZSTD).
    """
    check_sql_is_safe_select(sql, db_engine, dataset_name)
    log_executed_sql(state_dir, dataset_name, sql)

    if db_engine == "mssql":
        rows = fetch_mssql_rows(
            host=db_host,
            port=db_port,
            database=db_name,
            user=db_user,
            password=db_password,
            sql=sql,
        )
    elif db_engine == "postgres":
        rows = fetch_postgres_rows(
            host=db_host,
            port=db_port,
            database=db_name,
            user=db_user,
            password=db_password,
            sql=sql,
        )
    else:
        raise ValueError(f"Неподдерживаемый тип СУБД: {db_engine}")

    if not rows:
        return b"", 0

    # Нормализуем memoryview -> bytes для бинарных ссылок _IDRRef
    normalized_rows: list[dict[str, Any]] = []
    for r in rows:
        clean_row: dict[str, Any] = {}
        for k, v in r.items():
            if isinstance(v, (memoryview, bytearray)):
                clean_row[k] = bytes(v)
            else:
                clean_row[k] = v
        normalized_rows.append(clean_row)

    table = pa.Table.from_pylist(normalized_rows)
    buf = io.BytesIO()
    pq.write_table(table, buf, compression="zstd")
    return buf.getvalue(), table.num_rows
