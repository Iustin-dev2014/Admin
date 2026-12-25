from pathlib import Path
import unittest


class NexoraHomeContentTests(unittest.TestCase):
    def test_duplicated_technical_reference_sections_are_removed_without_touching_core_home_sections(self):
        root = Path(__file__).resolve().parents[2]
        page = (root / "server" / "templates" / "nexora_home.html").read_text(encoding="utf-8")
        for removed in ("manual-extins", "manual-avansat", "atelier-extins", "depth-card", "depth-section", "depth-scan", "NEXORA deep-dive"):
            self.assertNotIn(removed, page)
        for preserved in ('id="top"', 'id="platforma"', 'id="cum-functioneaza"', 'id="free"', 'id="siguranta"', 'Întrebări frecvente', 'Ai ajuns la capătul turului.'):
            self.assertIn(preserved, page)
        self.assertIn('href="/hub/login"', page)
        self.assertIn('href="https://signup.api.umn.internal/nexora/sign-up"', page)


if __name__ == "__main__":
    unittest.main()
