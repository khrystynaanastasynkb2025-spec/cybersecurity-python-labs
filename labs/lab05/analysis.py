import math
import re
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
GROUP_SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


def _is_valid_date(value: str) -> bool:
    if not DATE_PATTERN.match(value):
        return False
    try:
        date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _parse_non_negative_float(raw_value: Any) -> tuple[float | None, str | None]:
    """Повертає (число, None) якщо коректне, або (None, причина_помилки)"""
    if raw_value is None or (isinstance(raw_value, float) and math.isnan(raw_value)):
        return None, "missing_number"

    text = str(raw_value).strip()
    if not text:
        return None, "empty_number"

    normalized = text.replace(",", ".")
    try:
        num = float(normalized)
    except ValueError:
        return None, f"invalid_number:{text}"

    if not math.isfinite(num):
        return None, f"non_finite:{text}"
    if num < 0:
        return None, f"negative_number:{text}"

    return num, None


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищає первинну таблицю та повертає (clean_df, rejected_df, quality_metrics)"""
    if raw_df.empty:
        clean_empty = pd.DataFrame(columns=RAW_COLUMNS)
        rejected_empty = pd.DataFrame(columns=REJECTED_COLUMNS)
        metrics = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return clean_empty, rejected_empty, metrics

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.to_dict(orient="records"):
        record_id = str(row.get("record_id") or "").strip()
        observed_at = str(row.get("observed_at") or "").strip()
        group = str(row.get("group") or "").strip()
        x_raw = "" if row.get("x") is None else str(row.get("x")).strip()
        y_raw = "" if row.get("y") is None else str(row.get("y")).strip()

        base_record = {
            "source_file": row.get("source_file", ""),
            "card_index": row.get("card_index", 0),
            "record_id": record_id,
            "observed_at": observed_at,
            "group": group,
            "x": x_raw,
            "y": y_raw,
        }

        if not record_id:
            rejected_rows.append({**base_record, "reason": "missing_record_id"})
            continue

        if not _is_valid_date(observed_at):
            rejected_rows.append({**base_record, "reason": "invalid_observed_at"})
            continue

        if group not in ALLOWED_GROUPS:
            rejected_rows.append({**base_record, "reason": "invalid_group"})
            continue

        x_num, x_err = _parse_non_negative_float(x_raw)
        if x_err is not None or x_num is None:
            rejected_rows.append({**base_record, "reason": f"invalid_x:{x_err}"})
            continue

        if y_raw in ("", "—"):
            y_num = np.nan
        else:
            parsed_y, y_err = _parse_non_negative_float(y_raw)
            if y_err is not None or parsed_y is None:
                rejected_rows.append({**base_record, "reason": f"invalid_y:{y_err}"})
                continue
            y_num = parsed_y

        valid_rows.append(
            {
                "source_file": base_record["source_file"],
                "card_index": int(base_record["card_index"]),
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": float(x_num),
                "y": float(y_num) if not math.isnan(y_num) else np.nan,
            }
        )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)

    if valid_rows:
        valid_df = pd.DataFrame(valid_rows, columns=RAW_COLUMNS)
        valid_df["x"] = pd.to_numeric(valid_df["x"], errors="raise")
        valid_df["y"] = pd.to_numeric(valid_df["y"], errors="raise")
        before_dedup = len(valid_df)
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"], keep="first"
        ).reset_index(drop=True)
        duplicate_count = before_dedup - len(clean_df)
    else:
        clean_df = pd.DataFrame(columns=RAW_COLUMNS)
        duplicate_count = 0

    raw_count = len(raw_df)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise RuntimeError("Порушено баланс контролю якості записів.")

    quality = {
        "raw_count": int(raw_count),
        "rejected_count": int(rejected_count),
        "duplicate_count": int(duplicate_count),
        "clean_count": int(clean_count),
        "missing_y_count": int(missing_y_count),
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Формує групове зведення за ознакою group."""
    if clean_df.empty:
        return pd.DataFrame(columns=GROUP_SUMMARY_COLUMNS)

    summary_rows: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        rows_count = len(grp)
        known_series = grp["y"].dropna()
        known_count = len(known_series)
        missing_count = rows_count - known_count

        if known_count > 0:
            mean_val: float | None = float(known_series.mean())
            median_val: float | None = float(known_series.median())
            above_count = int((known_series >= threshold).sum())
        else:
            mean_val = None
            median_val = None
            above_count = 0

        summary_rows.append(
            {
                "group": str(group_name),
                "rows": rows_count,
                "known_y": known_count,
                "missing_y": missing_count,
                "mean_y": mean_val,
                "median_y": median_val,
                "above_count": above_count,
            }
        )

    return (
        pd.DataFrame(summary_rows, columns=GROUP_SUMMARY_COLUMNS)
        .sort_values(by="group", ascending=True, kind="mergesort")
        .reset_index(drop=True)
    )


def compute_correlation(df: pd.DataFrame) -> dict[str, Any]:
    """Обчислює кореляцію Пірсона між x та y за повними парами."""
    paired = df[["x", "y"]].dropna()
    pairs_count = len(paired)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = paired["x"].to_numpy(dtype=float)
    y_arr = paired["y"].to_numpy(dtype=float)

    if np.ptp(x_arr) == 0 or np.ptp(y_arr) == 0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    result = pearsonr(x_arr, y_arr)
    r_value = float(result.statistic)
    if not math.isfinite(r_value):
        raise ValueError("Невизначений або нескінченний коефіцієнт кореляції Пірсона.")

    return {"pairs": pairs_count, "r": r_value, "status": "ok"}


def analyze_dataframe(
    raw_df: pd.DataFrame,
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Виконує повний цикл очищення, групування, NumPy-розрахунків та кореляції"""
    clean_df, rejected_df, quality = clean_records(raw_df)
    if clean_df.empty:
        raise ValueError("Після очищення не залишилося жодного придатного рядка.")

    group_summary_df = build_group_summary(clean_df, threshold=threshold)

    known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if len(known_y) == 0:
        numpy_summary: dict[str, float | None] = {"mean_y": None, "std_y": None}
    else:
        if not np.all(np.isfinite(known_y)):
            raise ValueError("Масив відомих значень y містить нескінченні числа.")
        mean_y = float(np.mean(known_y))
        std_y = float(np.std(known_y, ddof=0))
        if not (math.isfinite(mean_y) and math.isfinite(std_y)):
            raise ValueError(
                "Помилка обчислення середнього або стандартного відхилення NumPy."
            )
        numpy_summary = {"mean_y": mean_y, "std_y": std_y}

    overall_corr = compute_correlation(clean_df)
    by_group_corr: dict[str, dict[str, Any]] = {}
    for group_name, grp in clean_df.groupby("group", sort=True):
        by_group_corr[str(group_name)] = compute_correlation(grp)

    summary_payload: dict[str, Any] = {
        "variant": int(variant),
        "threshold": int(threshold)
        if float(threshold).is_integer()
        else float(threshold),
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }

    return clean_df, rejected_df, group_summary_df, summary_payload
