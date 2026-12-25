"""Run with: python -m unittest discover tests -t ."""
import unittest

from attacks.common import DOCTOR
from benchmark import ATTACKS
from database import reset_database
from security.authentication import MAX_ATTEMPTS, clear_failures
from security.layers import Layers
from services import login, read_record


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_database()

    def setUp(self):
        clear_failures()

    def check_attacks(self, layers, expected):
        for attack in ATTACKS.values():
            for case in attack.cases():
                with self.subTest(attack=attack.TITLE, case=case.name):
                    clear_failures()
                    self.assertEqual(case.succeeded(case.run(layers)), expected)

    def test_attacks_succeed_without_defence(self):
        self.check_attacks(Layers.none(), True)

    def test_attacks_fail_with_all_layers(self):
        self.check_attacks(Layers(), False)

    def test_correct_password_is_accepted(self):
        self.assertEqual(login("doc", "doctor123", Layers()).status, "ALLOWED")

    def test_doctor_reads_own_patient(self):
        self.assertEqual(read_record(DOCTOR, "patient_1.txt", Layers()).status, "ALLOWED")

    def test_lockout_blocks_even_the_correct_password(self):
        for _ in range(MAX_ATTEMPTS):
            login("doc", "wrong", Layers())
        self.assertEqual(login("doc", "doctor123", Layers()).status, "BLOCKED")


if __name__ == "__main__":
    unittest.main()
