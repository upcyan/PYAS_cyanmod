"""Real Windows PowerShell output and generated menu script regression checks.

生成脚本的端到端执行(PYAS_IT_MENU_INIT=1 显式开启)按生产命令原样
`Bypass -File`;直接跑会触发杀软行为防御日志,默认跳过。
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

import build_menu
from PYAS_Encoding import decode_process_output


class LogEncodingTests(unittest.TestCase):
    def test_utf8_and_legacy_windows_output(self):
        message = '拒绝访问：中文路径 C:\\测试\\程序.exe'
        self.assertEqual(decode_process_output(message.encode('utf-8')), message)
        self.assertEqual(decode_process_output(message.encode('utf-8-sig')), message)
        # Only the ACP query is native; the decoder itself is platform-neutral.
        with patch('PYAS_Encoding.ctypes.windll', SimpleNamespace(kernel32=SimpleNamespace(GetACP=lambda: 936)), create=True), patch('PYAS_Encoding.os', SimpleNamespace(name='nt')):
            self.assertEqual(decode_process_output(message.encode('gbk')), message)
            self.assertNotIn('\ufffd', decode_process_output(b'\xff'))

    @unittest.skipUnless(os.name == 'nt', 'requires Windows PowerShell')
    def test_actual_powershell_chinese_stdout_stderr(self):
        result = build_menu.run_powershell("Write-Output '中文路径：测试'; [Console]::Error.WriteLine('拒绝访问：警告'); exit 7")
        self.assertEqual(result.returncode, 7)
        self.assertIn('中文路径：测试', result.stdout)
        self.assertIn('拒绝访问：警告', result.stderr)

    # 下面这条按生产文档原样执行 `Bypass -File`(build_menu.py 打印的安装命令),
    # 但「%TEMP% 里的 ps1 + Bypass」正是杀软行为防御的投放特征
    # (火绒「利用PowerShell执行可疑脚本」),全量跑测会写一条日志。
    # 默认跳过;需要复核生成脚本参数解析时显式设 PYAS_IT_MENU_INIT=1。
    @unittest.skipUnless(
        os.name == 'nt' and os.environ.get('PYAS_IT_MENU_INIT') == '1',
        'opt-in via PYAS_IT_MENU_INIT=1: Bypass + temp ps1 会触发杀软行为日志')
    def test_generated_defaults_resolve_after_param_without_registration(self):
        with tempfile.TemporaryDirectory(prefix='PYAS 中文菜单 ') as directory:
            root = Path(directory)
            with patch.object(build_menu, 'OUT', root):
                build_menu.write_scripts('3.7.0.4', 'PYAS_Menu_v3.7.0.4.msix')
            script = (root / 'register_menu.ps1').read_text(encoding='utf-8-sig')
            # Run the exact initialization; stop before any certificate/package operations.
            prefix = script.split('if ([Environment]::OSVersion')[0]
            probe = root / '初始化.ps1'
            probe.write_text(prefix + '\n[Console]::WriteLine($Msix); [Console]::Error.WriteLine($Cer)\n', encoding='utf-8-sig')
            result = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
                                     '-File', str(probe), '-ExternalLocation', str(root)], capture_output=True)
            self.assertEqual(result.returncode, 0, decode_process_output(result.stderr))
            self.assertEqual(result.stdout.decode('utf-8').strip(), str(root / 'PYAS_Menu_v3.7.0.4.msix'))
            self.assertEqual(result.stderr.decode('utf-8').strip(), str(root / 'menu_cert.cer'))


if __name__ == '__main__':
    unittest.main()
