"""日志路径探测回归:未提权启动不得卡在日志目录的可写性试探上。

背景:3.7.6 把报告日志改到 ProgramData,再用 tempfile.mkstemp 试探目录可写。
目标目录不可写时 CPython 把 PermissionError 当成「换个名字再试」,最多重试
TMP_MAX(约 23 万)次 —— 未提权启动会 CPU 空转几分钟、窗口一直不出现。
修法是只做一次独占创建,权限不足立刻回落到用户目录。
"""
import inspect
import os
import tempfile
import time
import unittest
from unittest.mock import patch

import PYAS_Diagnostics as diagnostics
from PYAS_DataPaths import user_data_dir


class ReportLogPathTests(unittest.TestCase):
    def test_fallback_path_is_user_writable_and_probe_is_removed(self):
        started = time.monotonic()
        path = diagnostics._writable_report_path(True)
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 2.0, "日志路径探测不得长时间重试")
        self.assertEqual(os.path.dirname(path), os.path.dirname(os.path.join(user_data_dir(), "Report.json")))
        leftovers = [n for n in os.listdir(os.path.dirname(path)) if n.startswith(".pyas-log-")]
        self.assertEqual(leftovers, [], "试探文件必须删除")

    def test_unwritable_directory_fails_once_instead_of_spinning(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as workspace:
            # 用一个必然创建失败的目录名模拟「受保护目录」:只允许一次尝试,
            # 失败立刻抛 OSError,由 report_log_path 走回落。
            missing = os.path.join(workspace, "absent", "Report.json")
            started = time.monotonic()
            with patch.object(diagnostics, "machine_state_path", return_value=missing):
                with self.assertRaises(OSError):
                    diagnostics._writable_report_path(False)
            self.assertLess(time.monotonic() - started, 2.0)

    def test_fresh_machine_creates_the_user_directory(self):
        """全新机器上用户数据目录尚不存在:回落探测要先建目录再试,不得因
        父目录缺失抛 Errno 2(CI 全新 runner 实测 2026-12-13;a0a26cb 的
        makedirs 曾在自动合并中丢失,本用例锁死)。"""
        with tempfile.TemporaryDirectory() as workspace:
            fresh = os.path.join(workspace, "PYAS")
            self.assertFalse(os.path.isdir(fresh), "前置:目录应尚不存在")
            # 函数体在调用时 from PYAS_DataPaths import user_data_dir:
            # 必须补丁源头模块的属性,而不是 diagnostics 里的引用
            with patch("PYAS_DataPaths.user_data_dir", return_value=fresh):
                path = diagnostics._writable_report_path(True)
            self.assertEqual(os.path.dirname(path), fresh)
            self.assertTrue(os.path.isdir(fresh), "探测应顺带创建目录")
            self.assertFalse([n for n in os.listdir(fresh) if n.startswith(".pyas-log-")],
                             "试探文件必须删除")

    def test_probe_never_uses_mkstemp(self):
        source = inspect.getsource(diagnostics._writable_report_path)
        self.assertNotIn("mkstemp(", source, "不可写目录上的临时文件创建会重试到 TMP_MAX")


if __name__ == "__main__":
    unittest.main()
