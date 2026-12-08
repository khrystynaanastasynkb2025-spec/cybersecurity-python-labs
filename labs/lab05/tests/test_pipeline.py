import pandas as pd
import pytest

from labs.lab05.analysis import analyze_dataframe, clean_records, compute_correlation
from labs.lab05.parsing import parse_page


def test_parse_page_ignores_outside_elements() -> None:
    html = """
    <html>
      <body>
        <article class="measurement" data-id="OUTSIDE-1">
          <time datetime="2026-10-19">2026-10-19</time>
          <span class="group">group-1</span>
          <span class="x">10</span>
          <span class="y">100</span>
        </article>
        <main id="measurements">
          <article class="measurement" data-id="INSIDE-1">
            <time datetime="2026-10-19">2026-10-19</time>
            <span class="group">group-1</span>
            <span class="x">25,5</span>
            <span class="y">1200</span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, source_file="page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "INSIDE-1"
    assert records[0]["x"] == "25,5"
    assert records[0]["card_index"] == 1


def test_cleaning_comma_missing_and_invalid_y() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "R-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "12,5",
                "y": "1500,75",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "R-2",
                "observed_at": "2026-10-19",
                "group": "group-2",
                "x": "20",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "R-3",
                "observed_at": "2026-10-19",
                "group": "group-3",
                "x": "30",
                "y": "abc",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)

    assert quality["raw_count"] == 3
    assert quality["clean_count"] == 2
    assert quality["rejected_count"] == 1
    assert quality["missing_y_count"] == 1

    assert clean_df.loc[0, "x"] == pytest.approx(12.5)
    assert clean_df.loc[0, "y"] == pytest.approx(1500.75)
    assert pd.isna(clean_df.loc[1, "y"])
    assert rejected_df.loc[0, "record_id"] == "R-3"


def test_duplicate_record_id_keeps_first_valid() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "500",
            },
            {
                "source_file": "page_2.html",
                "card_index": 4,
                "record_id": "DUP-1",
                "observed_at": "2026-10-20",
                "group": "group-1",
                "x": "99",
                "y": "999",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)

    assert len(rejected_df) == 0
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "x"] == pytest.approx(10.0)


def test_reference_example_from_section_6_2() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "T-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "T-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "T-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )

    _, _, group_summary_df, summary = analyze_dataframe(raw_df, variant=1, threshold=30)

    assert summary["quality"]["clean_count"] == 3
    assert summary["quality"]["missing_y_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert group_summary_df.loc[0, "mean_y"] == pytest.approx(20.0)
    assert group_summary_df.loc[0, "median_y"] == pytest.approx(20.0)
    assert group_summary_df.loc[0, "above_count"] == 1


def test_negative_linear_correlation() -> None:
    df = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    corr = compute_correlation(df)

    assert corr["pairs"] == 3
    assert corr["status"] == "ok"
    assert corr["r"] == pytest.approx(-1.0)
