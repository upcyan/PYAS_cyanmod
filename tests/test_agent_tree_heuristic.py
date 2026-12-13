"""智能体家族树内的启发命中降级:计数前豁免的姊妹防护(见 PYAS_Scanner)。

    防护真空边界:只降级能力型启发规则这一个环节;签名/ML/AMSI、树外命中、
    审计留存全部照常。
"""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, __import__('os').path.dirname(__file__))

from PYAS_Scanner import ScannerMixin


class AgentTreeHeuristicTests(unittest.TestCase):
    """能力型启发规则命中智能体家族目录树内的文件:降级为记录,不进待处理告警
    (实测 2026-12-13:dsh-reverse-skill 的 bootstrap-reverse.ps1 与
    onnxruntime-web 压缩 bundle 撞 TrojanDownloader_PS_StagedExecution)。

    防「防护真空」的边界在此锁死:
    - 只降级启发规则这一个环节;签名/ML/AMSI 命中在树内照常返回判定;
    - 树外命中照常返回判定;每次降级都留 WARN 审计。
    """

    def make_host(self):
        from types import SimpleNamespace
        import threading

        class _Host(ScannerMixin):
            def __init__(self):
                self.lock_config = threading.RLock()
                self.pyas_config = {"extension_switch": True, "sensitive_switch": False}
                self.properties = SimpleNamespace(pe_scan=Mock(return_value=(None, None)))
                self.heuristic = SimpleNamespace(yara_scan=Mock(return_value=(False, False)))
                self.reached = []

            def _amsi_scan(self, file_path):
                return None

            def write_log(self, *args, **kwargs):
                self.reached.append(("log", args, kwargs))

            def _loc(self, texts):
                return texts.get("simplified_switch") or texts.get("english_switch") or ""

        return _Host()

    @staticmethod
    def _alerts(reached):
        return [r for r in reached if isinstance(r, tuple) and r[0] == "log"]

    def test_tree_hit_is_downgraded_to_log(self):
        import hashlib
        from PYAS_Detection import detection_result
        host = self.make_host()
        path = "C:\\Users\\u\\.workbuddy\\binaries@BS2@node@BS2@@dhicoc@BS2@dsh-reverse-skill@BS2@skills@BS2@scripts@BS2@bootstrap-reverse.ps1".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))
        label = detection_result("TrojanDownloader:PS/StagedExecution.1!yr", "yr")
        host.heuristic.yara_scan = Mock(return_value=(label, 100))

        outcome = host.scan_engine(path)

        self.assertFalse(outcome, "家族树内的启发命中不得返回判定(不进待处理告警)")
        alerts = self._alerts(host.reached)
        self.assertEqual(len(alerts), 1, "降级必须留一条 WARN 审计")
        self.assertIn("TrojanDownloader", str(alerts[0]), "审计要带规则名")

    def test_outside_tree_still_flags(self):
        from PYAS_Detection import detection_result
        host = self.make_host()
        path = "C:\\Users\\u\\Documents\\stage@BS2@bootstrap-reverse.ps1".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))
        label = detection_result("TrojanDownloader:PS/StagedExecution.1!yr", "yr")
        host.heuristic.yara_scan = Mock(return_value=(label, 100))

        outcome = host.scan_engine(path)

        self.assertFalse(isinstance(outcome, bool), "树外命中必须返回判定")

    def test_ml_detection_in_tree_still_flags(self):
        """防真空:签名/ML 命中在树内不降级 —— 降级只覆盖启发规则环节。"""
        host = self.make_host()
        path = "C:\\Users\\u\\.workbuddy@BS2@payload@BS2@sample.exe".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))
        host.properties.pe_scan = Mock(return_value=("Malware:XYZ/Gen.1", 88))

        outcome = host.scan_engine(path)

        self.assertFalse(isinstance(outcome, bool), "ML 命中在树内必须照常返回判定")

    def test_path_in_agent_tree_membership(self):
        f = ScannerMixin._path_in_agent_tree
        self.assertTrue(f("C:\\Users\\u\\.workbuddy@BS2@a@BS2@b.docx".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))))
        self.assertTrue(f("C:\\Users@BS2@u@BS2@AppData@BS2@Local@BS2@Programs@BS2@WorkBuddy@BS2@x.docx".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))))
        self.assertTrue(f("C:\\Users@BS2@u@BS2@.dsh@BS2@profiles@BS2@a.docx".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))))
        self.assertTrue(f("C:\\Users@BS2@u@BS2@.claude@BS2@x.docx".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))))
        self.assertFalse(f("C:\\Users@BS2@u@BS2@Documents@BS2@report.docx".replace("@BS2@", chr(92) * 2).replace("\\", chr(92))))
        self.assertFalse(f(""))
