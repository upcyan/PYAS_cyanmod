"""原生兜底裁决窗(WebView2 不可用时的最后一道界面)的文案与决策契约。

背景:2026-12-16 实测 WebView2 Runtime 自动更新后,长驻进程里的 pywebview
创建威胁窗三连失败,降级到 MessageBoxW —— 系统「是/否」按钮语义与直觉相反,
用户把「是」当成拦截。这里锁死:
- 按钮文案是显式的「允许放行 / 继续拦截」,不再走 MessageBoxW;
- 只有「允许放行」映射 allow;「继续拦截」/关闭/Esc/初始化失败全部 block。
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import PYAS_Dialog
from PYAS_Dialog import (
    ID_ALLOW_BUTTON,
    ID_BLOCK_BUTTON,
    WM_CLOSE,
    WM_COMMAND,
    _DecisionRequest,
    _NativeVerdictDialog,
    _ThreatPromptQueue,
    native_verdict_labels,
)


class _FakeDialog:
    instances = []
    result = "block"

    def __init__(self, title, message, labels, lang=""):
        self.title = title
        self.message = message
        self.labels = labels
        self.lang = lang
        _FakeDialog.instances.append(self)

    def run(self):
        return _FakeDialog.result


class NativeVerdictPromptTests(unittest.TestCase):
    def setUp(self):
        _FakeDialog.instances = []
        _FakeDialog.result = "block"

    def test_button_labels_are_explicit(self):
        self.assertEqual(
            native_verdict_labels("simplified_switch"),
            {"allow": "允许放行", "block": "继续拦截"},
        )
        self.assertEqual(
            native_verdict_labels("traditional_switch"),
            {"allow": "允許放行", "block": "繼續攔截"},
        )
        self.assertEqual(
            native_verdict_labels("english_switch"),
            {"allow": "Allow", "block": "Keep blocking"},
        )

    def test_prompt_uses_own_dialog_not_messagebox(self):
        request = _DecisionRequest("simplified_switch", "文件防护", "检测到可疑文件已创建", None)
        queue = _ThreatPromptQueue()
        queue.__dict__.pop("_native_verdict_prompt", None)
        with patch.object(PYAS_Dialog, "_NativeVerdictDialog", _FakeDialog), patch.object(
            PYAS_Dialog.ctypes.windll.user32,
            "MessageBoxW",
            side_effect=AssertionError("不得再使用系统 MessageBoxW 的「是/否」按钮"),
        ):
            self.assertEqual(queue._native_verdict_prompt(request), "block")

        self.assertEqual(len(_FakeDialog.instances), 1)
        dialog = _FakeDialog.instances[0]
        self.assertEqual(dialog.title, "文件防护")
        self.assertEqual(dialog.message, "检测到可疑文件已创建")
        self.assertEqual(dialog.lang, "simplified_switch")
        self.assertEqual(dialog.labels, {"allow": "允许放行", "block": "继续拦截"})

    def test_prompt_returns_allow_when_dialog_does(self):
        _FakeDialog.result = "allow"
        request = _DecisionRequest("simplified_switch", "文件防护", "正文", None)
        queue = _ThreatPromptQueue()
        queue.__dict__.pop("_native_verdict_prompt", None)
        with patch.object(PYAS_Dialog, "_NativeVerdictDialog", _FakeDialog):
            self.assertEqual(queue._native_verdict_prompt(request), "allow")

    def test_only_allow_button_maps_to_allow(self):
        self.assertEqual(_NativeVerdictDialog._choice_for_command(ID_ALLOW_BUTTON), "allow")
        self.assertEqual(_NativeVerdictDialog._choice_for_command(ID_BLOCK_BUTTON), "block")
        self.assertEqual(_NativeVerdictDialog._choice_for_command(0), "block")

    def test_close_and_block_button_both_fail_closed(self):
        labels = {"allow": "允许放行", "block": "继续拦截"}
        allow_dialog = _NativeVerdictDialog("标题", "正文", labels, "simplified_switch")
        self.assertEqual(allow_dialog.choice, "block", "未决策的初始值必须 fail-closed")
        self.assertEqual(allow_dialog.wndproc(0, WM_COMMAND, ID_ALLOW_BUTTON, 0), 0)
        self.assertEqual(allow_dialog.choice, "allow")

        block_dialog = _NativeVerdictDialog("标题", "正文", labels, "simplified_switch")
        self.assertEqual(block_dialog.wndproc(0, WM_COMMAND, ID_BLOCK_BUTTON, 0), 0)
        self.assertEqual(block_dialog.choice, "block")

        closing_dialog = _NativeVerdictDialog("标题", "正文", labels, "simplified_switch")
        self.assertEqual(closing_dialog.wndproc(0, WM_CLOSE, 0, 0), 0)
        self.assertEqual(closing_dialog.choice, "block")


if __name__ == "__main__":
    unittest.main()
