"""Protect the feature skill's local task and side-effect boundaries."""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/csharp-feature-development/SKILL.md"


class FeatureScopeTest(unittest.TestCase):
    def test_feature_limits_persistent_state_to_opted_in_memory(self):
        text = SKILL.read_text(encoding="utf-8")
        self.assertIn("Не читай и не изменяй постоянное состояние других навыков, кроме разрешенного протокола review-memory", text)

    def test_skills_share_guarded_memory_protocol(self):
        for name, domain in (("csharp-feature-development", "csharp"),
                             ("csharp-backend-review", "csharp"),
                             ("csharp-ru-engineering-review", "engineering"),
                             ("csharp-security-audit", "csharp")):
            with self.subTest(skill=name):
                text = (ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
                for marker in ("review-memory", f"recall {domain}", f"--read-only recall {domain}",
                               f"propose {domain} --confirmed-user", "--topic",
                               "только если память разрешена", "Вложенные навыки recall не повторяют",
                               "ничего не записывай", "После основного ответа",
                               "явном подтверждении пользователем", "без установки",
                               "Не запускай наблюдателя", "не отправляй проектные данные провайдеру"):
                    self.assertIn(marker, text)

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
