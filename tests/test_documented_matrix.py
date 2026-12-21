"""Recompute the published examples with the checked-in matrix and README code."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
MATRIX = runpy.run_path(str(ROOT / "fold_matrix_basis.py"))
BASIS = MATRIX["MATRIX_BASIS"]
BIAS = MATRIX["BASE_BIAS"]
README = (ROOT / "README.md").read_text(encoding="utf-8")
CODE = re.search(r"```python\n(.*?)```", README, re.S).group(1)
DOCUMENTED = {}
exec(compile(CODE, "README.md:python", "exec"), DOCUMENTED)


class DocumentedMatrix(unittest.TestCase):
    def test_readme_first_eight_basis_values(self):
        self.assertEqual(DOCUMENTED["SAMPLE_BASIS"], BASIS[:8])
        self.assertEqual(DOCUMENTED["BASE_BIAS"], BIAS)
        self.assertEqual(len(BASIS), 512)
        self.assertTrue(all(0 <= value <= 0xFFFFFFFF for value in BASIS))

    def test_readme_lsb_first_fold(self):
        fold = DOCUMENTED["fold_sha512_digest"]
        self.assertEqual(fold(bytes(64), BASIS), BIAS)
        for bit, value in enumerate(BASIS):
            with self.subTest(bit=bit):
                self.assertEqual(fold((1 << bit).to_bytes(64, "little"), BASIS),
                                 BIAS ^ value)

    def test_report_fixed_hkeys(self):
        report = (ROOT / "security_audit_report.md").read_text(encoding="utf-8")
        examples = [json.loads(block) for block in
                    re.findall(r"```json\n(.*?)```", report, re.S)
                    if block.lstrip().startswith("{") and '"hkey"' in block]
        self.assertEqual(len(examples), 2)
        calculate = DOCUMENTED["calculate_hkey"]
        for example in examples:
            vector = example.get("data", example)
            with self.subTest(timestamp=vector["_time"]):
                path, timestamp = vector["path"], int(vector["_time"])
                bits = int.from_bytes(hashlib.sha512(f"{path}{timestamp}".encode()).digest(),
                                      "little")
                result = BIAS
                for bit, basis in enumerate(BASIS):
                    if bits & (1 << bit):
                        result ^= basis
                self.assertEqual(vector["hkey"], f"{result:08X}")
                self.assertEqual(calculate(path, timestamp, BASIS), vector["hkey"])
                self.assertEqual(calculate(path.rstrip("/"), timestamp, BASIS), vector["hkey"])
