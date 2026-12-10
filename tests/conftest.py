"""Добавляет папку src в путь импорта, чтобы тесты видели модули проекта."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
