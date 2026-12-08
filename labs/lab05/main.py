import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze_dataframe
from labs.lab05.parsing import parse_page
from shared.student import VARIANT_NUMBER

VARIANT_THRESHOLDS: dict[int, float] = {
    1: 1000,
}


def get_threshold_for_variant(variant: int) -> float:
    if variant not in VARIANT_THRESHOLDS:
        raise ValueError(
            f"Для варіанта {variant} не задано поріг T. Налаштуйте словник VARIANT_THRESHOLDS."
        )
    return VARIANT_THRESHOLDS[variant]


def run_pipeline(
    input_dir: Path, output_dir: Path, variant: int, threshold: float
) -> None:
    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Вхідний каталог не знайдено: '{input_dir}'.")

    if output_dir.exists():
        if not output_dir.is_dir():
            raise ValueError(f"Цільовий шлях не є каталогом: '{output_dir}'.")
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Цільовий каталог '{output_dir}' уже існує та не є порожнім. "
                "Вкажіть новий або порожній каталог, щоб не перезаписати попередні результати."
            )

    all_records: list[dict[str, str | int]] = []
    for filename in ("page_1.html", "page_2.html"):
        file_path = input_dir / filename
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError(
                f"Обов'язковий вхідний файл відсутній: '{file_path}'."
            )
        try:
            html_text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Помилка декодування UTF-8 у файлі '{file_path}': {exc.reason}."
            ) from exc
        except OSError as exc:
            raise OSError(
                f"Не вдалося прочитати файл '{file_path}': {exc.strerror}."
            ) from exc

        page_records = parse_page(html_text, source_file=filename)
        all_records.extend(page_records)

    raw_df = pd.DataFrame(all_records)
    clean_df, rejected_df, group_summary_df, summary_payload = analyze_dataframe(
        raw_df=raw_df,
        variant=variant,
        threshold=threshold,
    )

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean_path = output_dir / "clean.csv"
        rejected_path = output_dir / "rejected.csv"
        group_summary_path = output_dir / "group_summary.csv"
        summary_json_path = output_dir / "summary.json"

        clean_df.to_csv(clean_path, index=False, encoding="utf-8")
        rejected_df.to_csv(rejected_path, index=False, encoding="utf-8")
        group_summary_df.to_csv(group_summary_path, index=False, encoding="utf-8")

        with summary_json_path.open("w", encoding="utf-8") as f:
            json.dump(summary_payload, f, ensure_ascii=False, indent=2, allow_nan=False)
    except OSError as exc:
        raise OSError(
            f"Помилка запису вихідних файлів у каталог '{output_dir}': {exc.strerror}. "
            "Результат може бути неповним."
        ) from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Аналітичний конвеєр для розбору HTML-сторінок та формування звіту."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Шлях до каталогу з файлами page_1.html та page_2.html.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Шлях до нового або порожнього каталогу для збереження результатів.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        threshold = get_threshold_for_variant(int(VARIANT_NUMBER))
        run_pipeline(
            input_dir=args.input_dir,
            output_dir=args.output_dir,
            variant=int(VARIANT_NUMBER),
            threshold=threshold,
        )
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Помилка виконання: {exc}", file=sys.stderr)
        return 1

    print(
        f"Обробку успішно завершено. Чотири вихідні файли збережено у '{args.output_dir}'."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
