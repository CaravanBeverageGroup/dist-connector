from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from . import __version__
from .db_reader import execute_dataset_to_parquet
from .verifier import (
    SignatureVerificationError,
    SqlGuardError,
    verify_and_parse_manifest,
)

DATASET_ORDER = ("sku", "outlets", "sales", "stocks")


def get_env(name: str, default: str = "", required: bool = False) -> str:
    val = os.getenv(name, default).strip()
    if required and not val:
        sys.exit(f"Критическая ошибка: не задана переменная окружения {name}")
    return val


def send_heartbeat(
    *,
    client: httpx.Client,
    hub_url: str,
    status: str,
    rows: int,
    duration_s: float,
    error: str,
    config_version: int,
) -> None:
    payload = {
        "status": status,
        "rows": rows,
        "duration_s": round(duration_s, 3),
        "error": error[:1500],
        "connector_version": __version__,
        "config_version": config_version,
    }
    try:
        resp = client.post(f"{hub_url}/heartbeat", json=payload, timeout=15.0)
        resp.raise_for_status()
    except Exception as exc:
        logging.getLogger("dist_connector").error(
            "Не удалось отправить heartbeat на сервер: %s", exc
        )


def is_run_due(manifest: dict[str, Any], state_dir: Path) -> bool:
    """
    Определяет, нужно ли выполнять выгрузку в текущем 15-минутном тике:
    - если FORCE_RUN=1 в окружении или run_now=true в подписанном манифесте — запускаем сразу;
    - иначе проверяем, прошло ли не менее 4 часов с последнего успешного прогона (либо по слоту).
    """
    if os.getenv("FORCE_RUN", "").strip() in ("1", "true", "yes"):
        return True
    if bool(manifest.get("run_now")):
        return True

    last_run_file = state_dir / "last_successful_run.json"
    if not last_run_file.exists():
        return True

    try:
        data = json.loads(last_run_file.read_text(encoding="utf-8"))
        last_ts = float(data.get("timestamp_utc") or 0.0)
        last_cfg = int(data.get("config_version") or 0)
    except Exception:
        return True

    # Если вышла новая версия подписанного манифеста — выполняем сразу
    if int(manifest.get("config_version") or 0) > last_cfg:
        return True

    # По умолчанию выгрузка выполняется не чаще чем раз в 5.5 часов (4 раза в сутки)
    min_interval_s = float(os.getenv("MIN_RUN_INTERVAL_SECONDS", "19800"))
    return (time.time() - last_ts) >= min_interval_s


def mark_run_completed(state_dir: Path, config_version: int) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    last_run_file = state_dir / "last_successful_run.json"
    last_run_file.write_text(
        json.dumps(
            {
                "timestamp_utc": time.time(),
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "config_version": config_version,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def compute_date_windows(window_days: int) -> list[tuple[date, date]]:
    """
    Возвращает список интервалов (date_from, date_to):
    - В обычном режиме: одно скользящее окно [today - window_days, today].
    - В режиме исторического бэкфилла (BACKFILL_FROM / BACKFILL_TO): разбивает период кусками по 30 дней,
      чтобы не нагружать рабочую базу 1С партнера одним тяжелым запросом.
    """
    bf_from = os.getenv("BACKFILL_FROM", "").strip()
    bf_to = os.getenv("BACKFILL_TO", "").strip()
    if bf_from and bf_to:
        start = date.fromisoformat(bf_from)
        end = date.fromisoformat(bf_to)
        windows: list[tuple[date, date]] = []
        cur = start
        while cur <= end:
            chunk_end = min(cur + timedelta(days=29), end)
            windows.append((cur, chunk_end))
            cur = chunk_end + timedelta(days=1)
        return windows

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=max(1, window_days))
    return [(start_date, today)]


def run_job() -> int:
    log_level = get_env("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("dist_connector")

    hub_url = get_env("HUB_URL", required=True).rstrip("/")
    distributor_id = get_env("DISTRIBUTOR_ID", required=True)
    dist_token = get_env("DIST_TOKEN", required=True)

    db_host = get_env("DB_HOST", required=True)
    db_port = int(get_env("DB_PORT", "1433"))
    db_name = get_env("DB_NAME", required=True)
    db_user = get_env("DB_USER", required=True)
    db_password = get_env("DB_PASSWORD", required=True)

    state_dir = Path(get_env("STATE_DIR", "/var/lib/cbg-connector"))
    keys_dir = Path(
        os.getenv("KEYS_DIR", str(Path(__file__).resolve().parent.parent / "keys"))
    )

    started_at = time.monotonic()
    headers = {
        "Authorization": f"Bearer {dist_token}",
        "User-Agent": f"cbg-dist-connector/{__version__}",
    }

    with httpx.Client(headers=headers, timeout=60.0) as client:
        # 1. Забираем подписанный манифест
        try:
            resp = client.get(f"{hub_url}/config")
            resp.raise_for_status()
            envelope = resp.json()
        except Exception as exc:
            logger.error("Ошибка получения манифеста с %s/config: %s", hub_url, exc)
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="error",
                rows=0,
                duration_s=time.monotonic() - started_at,
                error=f"config_fetch_failed: {exc}",
                config_version=0,
            )
            return 1

        # 2. Проверяем подпись Ed25519 по сырым байтам, версию и SQL-guard
        try:
            manifest = verify_and_parse_manifest(
                envelope=envelope,
                keys_dir=keys_dir,
                expected_distributor_id=distributor_id,
                state_dir=state_dir,
            )
        except SignatureVerificationError as exc:
            logger.critical("ОШИБКА ПРОВЕРКИ ПОДПИСИ МАНИФЕСТА: %s", exc)
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="config_signature_invalid",
                rows=0,
                duration_s=time.monotonic() - started_at,
                error=str(exc),
                config_version=0,
            )
            return 1
        except SqlGuardError as exc:
            logger.critical("SQL-GUARD ОТКЛОНИЛ ЗАПРОС В МАНИФЕСТЕ: %s", exc)
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="sql_guard_rejected",
                rows=0,
                duration_s=time.monotonic() - started_at,
                error=str(exc),
                config_version=0,
            )
            return 1

        cfg_version = int(manifest["config_version"])
        db_engine = str(manifest["db_engine"])
        window_days = int(manifest.get("window_days") or 45)
        datasets: dict[str, Any] = manifest["datasets"]

        # 3. Проверяем, пора ли выполнять выгрузку
        if not is_run_due(manifest, state_dir):
            logger.info("Выгрузка по расписанию сейчас не требуется (idle).")
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="idle",
                rows=0,
                duration_s=time.monotonic() - started_at,
                error="",
                config_version=cfg_version,
            )
            return 0

        # 4. Выполняем выгрузку датасетов и отправку батчей в Parquet
        total_rows_sent = 0
        windows = compute_date_windows(window_days)

        try:
            for ds_name in DATASET_ORDER:
                if ds_name not in datasets:
                    continue
                raw_sql_template = str(datasets[ds_name]["sql"])

                # Справочники (sku, outlets) и текущие остатки не требуют разбивки по месяцам,
                # если в их SQL нет шаблонов {date_from} / {date_to}
                needs_date_window = (
                    "{date_from}" in raw_sql_template or "{date_to}" in raw_sql_template
                )
                ds_windows = windows if needs_date_window else [windows[-1]]

                for dt_from, dt_to in ds_windows:
                    rendered_sql = raw_sql_template.replace(
                        "{date_from}", dt_from.isoformat()
                    ).replace("{date_to}", dt_to.isoformat())

                    parquet_bytes, row_count = execute_dataset_to_parquet(
                        dataset_name=ds_name,
                        sql=rendered_sql,
                        db_engine=db_engine,
                        db_host=db_host,
                        db_port=db_port,
                        db_name=db_name,
                        db_user=db_user,
                        db_password=db_password,
                        state_dir=state_dir,
                    )

                    if row_count == 0:
                        logger.info(
                            "Датасет [%s] (%s..%s) вернул 0 строк — пропуск отправки.",
                            ds_name,
                            dt_from,
                            dt_to,
                        )
                        continue

                    batch_id = str(uuid.uuid4())
                    ingest_headers = {
                        "Content-Type": "application/octet-stream",
                        "X-Batch-Id": batch_id,
                        "X-Dataset": ds_name,
                        "X-Schema-Version": "1",
                        "X-Expected-Rows": str(row_count),
                        "X-Date-From": dt_from.isoformat(),
                        "X-Date-To": dt_to.isoformat(),
                        "X-Connector-Version": __version__,
                        "X-Config-Version": str(cfg_version),
                    }
                    ingest_resp = client.post(
                        f"{hub_url}/ingest",
                        headers=ingest_headers,
                        content=parquet_bytes,
                        timeout=180.0,
                    )
                    ingest_resp.raise_for_status()
                    total_rows_sent += row_count
                    logger.info(
                        "Отправлен батч %s [%s] (%s..%s): %d строк (%d байт Parquet)",
                        batch_id,
                        ds_name,
                        dt_from,
                        dt_to,
                        row_count,
                        len(parquet_bytes),
                    )

            mark_run_completed(state_dir, cfg_version)
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="ok",
                rows=total_rows_sent,
                duration_s=time.monotonic() - started_at,
                error="",
                config_version=cfg_version,
            )
            return 0

        except SqlGuardError as exc:
            logger.critical("SQL-guard заблокировал выполнение запроса: %s", exc)
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="sql_guard_rejected",
                rows=total_rows_sent,
                duration_s=time.monotonic() - started_at,
                error=str(exc),
                config_version=cfg_version,
            )
            return 1
        except Exception as exc:
            logger.exception("Ошибка во время выполнения выгрузки")
            send_heartbeat(
                client=client,
                hub_url=hub_url,
                status="error",
                rows=total_rows_sent,
                duration_s=time.monotonic() - started_at,
                error=str(exc),
                config_version=cfg_version,
            )
            return 1


if __name__ == "__main__":
    sys.exit(run_job())
