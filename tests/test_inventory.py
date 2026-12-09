import json
from pathlib import Path

import pytest
from openpyxl import Workbook

from dependency_analyzer.inventory import InventoryError, inventory


@pytest.mark.parametrize(
    "name,contents",
    [
        ("requirements.txt", "# comment\nFOO_bar==1.0 # test\nfoo-bar==1\nfoo-bar==2.0\n"),
        ("list.csv", "Biblioteca;Versão\nFOO_bar;1.0\nfoo-bar;1\nfoo-bar;2.0\n"),
        (
            "list.json",
            json.dumps(
                [
                    {"Library": name, "Version": version}
                    for name, version in [("FOO_bar", "1.0"), ("foo-bar", "1"), ("foo-bar", "2.0")]
                ]
            ),
        ),
    ],
)
def test_inventory_formats(tmp_path, name, contents):
    file = tmp_path / name
    file.write_text(contents, encoding="utf-8-sig")
    rows, meta = inventory(file, 65536, 100)
    assert [row.normalized_package_name for row in rows] == ["foo-bar", "foo-bar"]
    assert [row.normalized_version for row in rows] == ["1.0", "2.0"]
    assert meta["total_input_records"] == 3
    assert meta["total_duplicate_records"] == 1


def test_xlsx_and_formulas(tmp_path):
    file = tmp_path / "inventory.xlsx"
    book = Workbook()
    book.active.append(["Package", "Version"])
    book.active.append(["demo", "1!2.3+build"])
    book.active.append(["demo", "=1+2"])
    book.save(file)
    rows, _ = inventory(file, 65536, 100)
    assert rows[0].purl == "pkg:pypi/demo@1%212.3%2Bbuild"
    assert rows[1].status == "INVALID_INPUT"


def test_invalid_rows_and_limits(tmp_path):
    path = tmp_path / "input.txt"
    path.write_text("demo>=1\nbad name==2\ndemo==\ndemo==nonsense\ndemo==2; python_version<'3'\ndemo==2\n")
    rows, _ = inventory(path, 60000, 100)
    assert [row.status for row in rows] == [
        "UNSUPPORTED_INPUT",
        "INVALID_INPUT",
        "INVALID_INPUT",
        "INVALID_INPUT",
        "UNSUPPORTED_INPUT",
        "INCONCLUSIVE",
    ]
    with pytest.raises(InventoryError):
        inventory(path, 3, 100)
    with pytest.raises(InventoryError):
        inventory(path, 60000, 2)


def test_examples_xlsx():
    rows, _ = inventory(Path("examples/dependencies.xlsx"), 65536, 100)
    assert len(rows) == 4
