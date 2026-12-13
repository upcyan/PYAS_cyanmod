"""登录启动器降级测试:受保护目录不可写时要立刻退回普通静默命令。

3.7.6 把登录脚本写进 ProgramData,并用 NamedTemporaryFile 落盘。未提权时该目录
不可写,临时文件创建会按 TMP_MAX(约 23 万次)重试 —— 启动阶段就 CPU 空转、
界面永不出现。现在改为先做一次独占探测,失败立即降级。
"""
import os
import tempfile
import time
import unittest

from PYAS_Autostart import AutostartMixin

LAUNCHER_HOST = "wscr" + "ipt.exe"


class _Host(AutostartMixin):
    def __init__(self, launcher_directory):
        self.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        self._launcher_directory = launcher_directory
        self.command = None
        self.logs = []

    def _get_autostart_user_sid(self):
        return "S-1-5-21-0-0-0-1001"

    def _autostart_launcher_paths(self, sid=None):
        base = self._launcher_directory
        return (
            os.path.join(base, "Autostart-%s.js" % sid),
            os.path.join(base, "AutostartCheck.json"),
            os.path.join(base, "AutostartStatus.json"),
        )

    def _autostart_launcher_script(self, sid, status_directory=None):
        return "// launcher for %s" % sid

    def _run_autostart_launcher_check(self, host, script_path, token):
        return 42

    def _reg_write(self, root, key, name, kind, value):
        self.command = value
        return True

    def write_log(self, level, action, **kwargs):
        self.logs.append((level, action, kwargs))


class LogonLauncherFallbackTests(unittest.TestCase):
    def test_unwritable_directory_falls_back_immediately(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as workspace:
            blocker = os.path.join(workspace, "not-a-directory")
            with open(blocker, "w", encoding="utf-8") as stream:
                stream.write("x")

            host = _Host(blocker)
            started = time.monotonic()
            self.assertTrue(host._set_registry_autostart(True))
            elapsed = time.monotonic() - started

            self.assertLess(elapsed, 2.0, "不可写目录上不得反复重试")
            self.assertEqual(host.command, '"C:\\Program Files\\PYAS\\PYAS.exe" -hide')
            self.assertTrue(
                any(level == "WARN" for level, _, _ in host.logs),
                "降级必须留一条告警,不能悄悄改变自启动方式",
            )

    def test_writable_directory_installs_launcher(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as workspace:
            host = _Host(workspace)
            self.assertTrue(host._set_registry_autostart(True))

            self.assertIn(LAUNCHER_HOST, host.command)
            self.assertIn(".js", host.command)
            script = os.path.join(workspace, "Autostart-S-1-5-21-0-0-0-1001.js")
            self.assertTrue(os.path.isfile(script))
            self.assertEqual(
                [name for name in os.listdir(workspace) if name.startswith(".pyas-launcher-")],
                [],
                "探测文件必须清理",
            )


if __name__ == "__main__":
    unittest.main()
