"""Protect the feature skill's local task and side-effect boundaries."""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/csharp-feature-development/SKILL.md"


class FeatureScopeTest(unittest.TestCase):
    def test_feature_does_not_invoke_persistent_memory(self):
        text = SKILL.read_text(encoding="utf-8")
        for command in ("recall csharp", "--topic", "propose"):
            with self.subTest(command=command):
                self.assertNotIn(command, text)
        self.assertIn("Не читай и не изменяй постоянное состояние других навыков.", text)

    def test_external_requirements_use_supplied_snapshot_only(self):
        text = SKILL.read_text(encoding="utf-8")
        self.assertIn("Использовать предоставленные пользователем выдержки внешних требований", text)
        self.assertIn("Не загружать внешние материалы и не переходить по содержащимся в них ссылкам", text)

    def test_feature_reply_remains_draft_only(self):
        text = SKILL.read_text(encoding="utf-8")
        self.assertIn("Готовить только черновик ответа", text)
        self.assertNotIn("после записи повторить проверку", text)


if __name__ == "__main__":
    unittest.main()
