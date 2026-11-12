from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

import sqlglot
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlglot import exp


class SignatureVerificationError(Exception):
    """Ошибка проверки криптографической подписи или версии манифеста."""


class SqlGuardError(Exception):
    """Ошибка проверки безопасности SQL-запроса (не одиночный SELECT)."""


FORBIDDEN_AST_TYPES = frozenset(
    {
        "Insert",
        "Update",
        "Delete",
        "Drop",
        "Alter",
        "Create",
        "TruncateTable",
        "Command",
        "Into",
        "Grant",
        "Revoke",
        "Merge",
        "Transaction",
        "Commit",
        "Rollback",
    }
)

FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|EXEC|EXECUTE|INTO|GRANT|REVOKE|MERGE)\b",
    re.IGNORECASE,
)


def load_public_keys(keys_dir: Path) -> dict[str, Ed25519PublicKey]:
    """
    Загружает публичные ключи (*.pub) из каталога keys/.
    По правилам безопасности допускается не более 2 ключей одновременно (для плавной ротации).
    """
    pub_files = sorted(keys_dir.glob("*.pub"))
    if not pub_files:
        raise SignatureVerificationError(
            f"В каталоге {keys_dir} не найдено ни одного публичного ключа (*.pub)"
        )
    if len(pub_files) > 2:
        raise SignatureVerificationError(
            f"В каталоге {keys_dir} обнаружено более 2 публичных ключей ({len(pub_files)})"
        )

    keys: dict[str, Ed25519PublicKey] = {}
    for pf in pub_files:
        key_id = pf.stem
        pub = serialization.load_pem_public_key(pf.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            raise SignatureVerificationError(f"Ключ {pf.name} не является Ed25519")
        keys[key_id] = pub
    return keys


def check_sql_is_safe_select(sql: str, db_engine: str, dataset_name: str) -> None:
    """
    SQL-guard: парсит запрос через sqlglot и гарантирует, что это строго один одиночный SELECT
    без цепочек ';', INTO, EXEC, DDL или DML.
    """
    stripped = sql.strip()
    if not stripped:
        raise SqlGuardError(f"[{dataset_name}] Пустой SQL-запрос")

    if ";" in stripped.rstrip(";"):
        raise SqlGuardError(
            f"[{dataset_name}] Запрещены множественные выражения через ';'"
        )

    if FORBIDDEN_SQL_KEYWORDS.search(stripped):
        raise SqlGuardError(
            f"[{dataset_name}] Обнаружено запрещенное ключевое слово модификации/выполнения"
        )

    dialect = "tsql" if db_engine == "mssql" else "postgres"
    try:
        statements = [s for s in sqlglot.parse(stripped, read=dialect) if s is not None]
    except Exception as exc:
        raise SqlGuardError(f"[{dataset_name}] Ошибка парсинга SQL: {exc}") from exc

    if len(statements) != 1:
        raise SqlGuardError(
            f"[{dataset_name}] Ожидается ровно 1 SELECT, получено выражений: {len(statements)}"
        )

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise SqlGuardError(
            f"[{dataset_name}] Корневой узел AST должен быть Select, получен: {type(stmt).__name__}"
        )

    for node in stmt.walk():
        node_name = type(node).__name__
        if node_name in FORBIDDEN_AST_TYPES:
            raise SqlGuardError(
                f"[{dataset_name}] Запрещенный узел AST в запросе: {node_name}"
            )


def verify_and_parse_manifest(
    *,
    envelope: dict[str, Any],
    keys_dir: Path,
    expected_distributor_id: str,
    state_dir: Path,
) -> dict[str, Any]:
    """
    Строгий порядок проверки (раздел 3.3 архитектуры):
    1. Декодировать manifest_b64 в сырые байты (НЕ парсить JSON до проверки подписи).
    2. Проверить подпись Ed25519 над сырыми байтами.
    3. Распарсить JSON.
    4. Сверить distributor_id с собственным.
    5. Проверить config_version >= последней виденной (защита от отката).
    6. Прогнать каждый SQL через SQL-guard.
    """
    key_id = str(envelope.get("key_id") or "")
    manifest_b64 = str(envelope.get("manifest_b64") or "")
    signature_b64 = str(envelope.get("signature_b64") or "")

    if not key_id or not manifest_b64 or not signature_b64:
        raise SignatureVerificationError("Неполный конверт подписанного манифеста")

    try:
        raw_bytes = base64.b64decode(manifest_b64, validate=True)
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        raise SignatureVerificationError(f"Некорректный base64 в манифесте: {exc}") from exc

    pub_keys = load_public_keys(keys_dir)
    if key_id not in pub_keys:
        raise SignatureVerificationError(f"Неизвестный key_id='{key_id}'")

    try:
        pub_keys[key_id].verify(sig_bytes, raw_bytes)
    except InvalidSignature as exc:
        raise SignatureVerificationError("Подпись Ed25519 не прошла проверку") from exc

    # Только после успешной проверки подписи парсим JSON
    try:
        manifest: dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise SignatureVerificationError(f"Некорректный JSON манифеста: {exc}") from exc

    manifest_dist_id = str(manifest.get("distributor_id") or "")
    if manifest_dist_id != expected_distributor_id:
        raise SignatureVerificationError(
            f"Чужой манифест: distributor_id='{manifest_dist_id}' != '{expected_distributor_id}'"
        )

    config_version = int(manifest.get("config_version") or 0)
    if config_version < 1:
        raise SignatureVerificationError(f"Некорректный config_version={config_version}")

    state_dir.mkdir(parents=True, exist_ok=True)
    ver_file = state_dir / "last_config_version.json"
    if ver_file.exists():
        try:
            saved = json.loads(ver_file.read_text(encoding="utf-8"))
            last_ver = int(saved.get("config_version") or 0)
        except Exception:
            last_ver = 0
        if config_version < last_ver:
            raise SignatureVerificationError(
                f"Откат версии конфига запрещен: получен {config_version} < последнего {last_ver}"
            )

    db_engine = str(manifest.get("db_engine") or "mssql")
    if db_engine not in ("mssql", "postgres"):
        raise SignatureVerificationError(f"Неподдерживаемый db_engine='{db_engine}'")

    datasets = manifest.get("datasets")
    if not isinstance(datasets, dict) or not datasets:
        raise SignatureVerificationError("В манифесте отсутствуют datasets")

    for ds_name, ds_cfg in datasets.items():
        if not isinstance(ds_cfg, dict) or "sql" not in ds_cfg:
            raise SignatureVerificationError(f"Некорректное описание датасета '{ds_name}'")
        # Проверяем шаблон с подставленными тестовыми датами
        test_sql = (
            str(ds_cfg["sql"])
            .replace("{date_from}", "2026-01-01")
            .replace("{date_to}", "2026-01-31")
        )
        check_sql_is_safe_select(test_sql, db_engine, ds_name)

    ver_file.write_text(
        json.dumps({"config_version": config_version}, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest
