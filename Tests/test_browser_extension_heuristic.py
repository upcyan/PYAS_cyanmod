"""浏览器扩展解包/安装目录内的启发命中降级为记录(与 97dd063 智能体目录树同一边界)。

实测 2026-12-16:Edge 商店安装 Avast Online Security & Privacy 扩展时,Chrome/Edge
把 CRX 解包到 %TEMP%\\scoped_dir*\\CRX_INSTALL\\background.js(1.7MB 压缩 bundle),
撞上能力型规则 Trojan_JS_FragmentedWSH。降级边界:
- 只降级启发规则这一个环节;签名/ML/AMSI 在扩展目录内照常返回判定;
- 扩展目录之外(含普通 Temp 目录、Documents)照常返回判定;
- 每次降级留 WARN 审计,带规则名。
"""
import os
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PYAS_Detection import detection_result
from PYAS_Scanner import ScannerMixin


class BrowserExtensionHeuristicTests(unittest.TestCase):
    def make_host(self):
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

    def hit(self, host, path, label="Trojan:JS/FragmentedWSH.2!yr"):
        host.heuristic.yara_scan = Mock(return_value=(detection_result(label, "yr"), 2))
        return host.scan_engine(path)

    def test_crx_install_temp_hit_is_downgraded(self):
        host = self.make_host()
        path = r"C:\Users\cyan\AppData\Local\Temp\scoped_dir109088_630576704\CRX_INSTALL\background.js"

        outcome = self.hit(host, path)

        self.assertFalse(outcome, "扩展解包目录内的启发命中不得返回判定")
        alerts = self._alerts(host.reached)
        self.assertEqual(len(alerts), 1, "降级必须留一条 WARN 审计")
        self.assertEqual("WARN", alerts[0][1][0])
        self.assertIn("FragmentedWSH", str(alerts[0]), "审计要带规则名")

    def test_installed_chrome_extension_hit_is_downgraded(self):
        host = self.make_host()
        path = (
            r"C:\Users\cyan\AppData\Local\Google\Chrome\User Data\Default\Extensions"
            r"\cfhdojbkjhnklbpkdaibdccddilifddb\3.99_0\background.js"
        )
        self.assertFalse(self.hit(host, path))
        self.assertEqual(1, len(self._alerts(host.reached)))

    def test_installed_edge_extension_hit_is_downgraded(self):
        host = self.make_host()
        path = (
            r"C:\Users\cyan\AppData\Local\Microsoft\Edge\User Data\Profile 1\Extensions"
            r"\eofcbnmajmjmplflkpfnkhbgnfccnmjc\22.11.180\background.js"
        )
        self.assertFalse(self.hit(host, path))
        self.assertEqual(1, len(self._alerts(host.reached)))

    def test_outside_extension_dirs_still_flags(self):
        cases = (
            r"C:\Users\cyan\Downloads\background.js",
            r"C:\Users\cyan\Documents\extensions\background.js",
            r"C:\Users\cyan\AppData\Local\Temp\scoped_dir109088_630576704\payload.js",
        )
        for path in cases:
            with self.subTest(path=path):
                host = self.make_host()
                outcome = self.hit(host, path)
                self.assertFalse(isinstance(outcome, bool), "扩展目录之外必须返回判定")
                self.assertEqual([], self._alerts(host.reached))

    def test_ml_detection_in_extension_dir_still_flags(self):
        """防真空:签名/ML 命中在扩展目录内不降级 —— 降级只覆盖启发规则环节。"""
        host = self.make_host()
        path = r"C:\Users\cyan\AppData\Local\Temp\scoped_dir1\CRX_INSTALL\payload.exe"
        host.properties.pe_scan = Mock(return_value=("Malware:XYZ/Gen.1", 88))

        outcome = host.scan_engine(path)

        self.assertFalse(isinstance(outcome, bool), "ML 命中在扩展目录内必须照常返回判定")

    def test_path_in_browser_extension_dir_membership(self):
        f = ScannerMixin._path_in_browser_extension_dir
        self.assertTrue(f(r"C:\Users\u\AppData\Local\Temp\scoped_dir10_20\CRX_INSTALL\background.js"))
        self.assertTrue(f(r"c:/users/u/appdata/local/temp/scoped_dir10_20/crx_install/a.js"))
        self.assertTrue(f(r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Extensions\abc\1.0_0\x.js"))
        self.assertTrue(f(r"C:\Users\u\AppData\Local\Microsoft\Edge\User Data\Profile 2\Extensions\abc\1.0\x.js"))
        self.assertFalse(f(r"C:\Users\u\AppData\Local\Temp\scoped_dir10_20\background.js"))
        self.assertFalse(f(r"C:\Users\u\Documents\extensions\abc\x.js"))
        self.assertFalse(f(r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\abc\x.js"))
        self.assertFalse(f(r"C:\Users\u\AppData\Local\BraveSoftware\Other\User Data\Default\Extensions\abc\x.js"))
        self.assertFalse(f(""))
        self.assertFalse(f(None))


if __name__ == "__main__":
    unittest.main()
