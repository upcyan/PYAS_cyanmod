"""原生威胁弹窗(WebView2 不可用时的完整降级界面)的行为契约。

覆盖:
- 队列失败后优先走完整原生会话;会话异常才退到最小裁决窗;
- 永久允许二次确认、临时/仅本次记住参数与网页版一致;
- 倒计时到点:AI 无结论交回用户、经典模式自动拦截;
- 误报入口收集范围/原因/备注并提交;
- 渲染使用后端下发的本地化档位、倒计时与 AI 建议。
"""
import os
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import PYAS_Dialog
from PYAS_Dialog import (
    _DecisionRequest,
    _NativeFalsePositiveDialog,
    _NativeThreatDialogSession,
    _ThreatPromptQueue,
    loc_dialog_text,
)


def _snapshot(**overrides):
    data = {
        "id": "req-1",
        "title": "文件防护",
        "summary": "检测到可疑文件已创建",
        "message": "检测到可疑文件已创建\r\n来源: C:\\x\\a.js",
        "decide": {
            "modes": [["permanent", "永久记住"], ["temp", "临时记住"], ["once", "仅本次"]],
            "allow": {"permanent": "永久允许", "temp": "临时允许(60 秒)", "once": "放行"},
            "block": {"permanent": "永久拦截", "temp": "临时拦截(60 秒)", "once": "本次阻止"},
        },
        "can_remember": True,
        "resolving": False,
        "identity_summary": "rule\nSHA-256: abc\nC:\\x\\a.js",
        "repeat_hint": "",
        "ai": None,
        "decision_error": False,
        "countdown": "",
        "waiting": "等待您的决定",
        "fp": {"button": "误报反馈", "scope_this": "仅此检测结果", "scope_file": "此文件的任何检测",
               "reason": "原因", "reasons": [["other", "其他"]], "note": "备注(可选)",
               "submit": "提交", "cancel": "取消"},
        "auto_action": "block",
    }
    data.update(overrides)
    return data


def _session():
    queue = _ThreatPromptQueue()
    owner = SimpleNamespace(pyas_config={}, write_log=Mock())
    return _NativeThreatDialogSession("simplified_switch", "文件防护", "正文", 30, str, queue, owner)


class NativeThreatSessionDecisionTests(unittest.TestCase):
    def setUp(self):
        self.session = _session()
        self.session.hwnd = 1
        self.session._controls = {
            "allow": 1, "block": 2, "fp": 3, "body": 4, "title": 5, "summary": 6, "status": 7,
            "mode_permanent": 8, "mode_temp": 9, "mode_once": 10,
        }
        self.session._set_text = Mock()
        self.session._enable = Mock()
        self.session._render = Mock()
        self.session.api = Mock()

    def _on(self, snapshot, mode):
        self.session._current_snapshot = snapshot
        self.session._mode = mode
        self.session._busy = False

    def test_permanent_allow_requires_second_confirmation(self):
        snapshot = _snapshot()
        self._on(snapshot, "permanent")
        self.session._on_allow()
        self.session.api.decide.assert_not_called()
        self.assertEqual(self.session._confirm_id, "req-1")
        self.session._on_allow()
        self.session.api.decide.assert_called_once_with("req-1", "permanent", True)

    def test_other_modes_decide_immediately(self):
        for mode, choice, remember in (
            ("once", "allow", False),
            ("temp", "allow", True),
            ("permanent", "block", True),
            ("once", "block", False),
        ):
            with self.subTest(mode=mode, choice=choice):
                self.session.api.reset_mock()
                snapshot = _snapshot()
                self._on(snapshot, mode)
                getattr(self.session, "_on_allow" if choice == "allow" else "_on_block")()
                self.session.api.decide.assert_called_once_with("req-1", choice, remember)

    def test_resolving_or_busy_ignores_clicks(self):
        self._on(_snapshot(resolving=True), "once")
        self.session._on_allow()
        self.session._on_block()
        self.session._on_fp()
        self.session.api.decide.assert_not_called()
        self.session.api.report_false_positive.assert_not_called()

    def test_block_cancels_pending_permanent_confirmation(self):
        snapshot = _snapshot()
        self._on(snapshot, "permanent")
        self.session._confirm_id = "req-1"
        self.session._on_block()
        self.assertIsNone(self.session._confirm_id)
        self.session.api.decide.assert_not_called()

    def test_false_positive_button_collects_and_submits(self):
        snapshot = _snapshot()
        self._on(snapshot, "once")
        fake_dialog = Mock()
        fake_dialog.run.return_value = ("file", "dev_tool", "note text")
        with patch.object(PYAS_Dialog, "_NativeFalsePositiveDialog", Mock(return_value=fake_dialog)):
            self.session._on_fp()
        self.session.api.report_false_positive.assert_called_once_with("req-1", "dev_tool", "note text", "file")


class NativeThreatRenderTests(unittest.TestCase):
    def setUp(self):
        self.session = _session()
        self.session.hwnd = 1
        self.session._controls = {"mode_permanent": 8, "mode_temp": 9, "mode_once": 10}
        self.session._set_text = Mock()
        self.session._enable = Mock()

    def _texts(self):
        return {call.args[0]: call.args[1] for call in self.session._set_text.call_args_list}

    def test_mode_labels_buttons_and_countdown(self):
        snapshot = _snapshot(countdown="30 秒后自动拦截", auto_action="block")
        self.session._mode = "temp"
        self.session._render(snapshot)
        texts = self._texts()
        self.assertEqual(texts["mode_permanent"], "永久记住")
        self.assertEqual(texts["allow"], "临时允许(60 秒)")
        self.assertEqual(texts["block"], "临时拦截(60 秒) 30 秒后自动拦截")
        self.assertEqual(texts["status"], "30 秒后自动拦截")

    def test_permanent_confirm_swaps_buttons_and_marks_body(self):
        snapshot = _snapshot(identity_summary="rule\nSHA-256: abc\nC:\\x\\a.js")
        self.session._mode = "permanent"
        self.session._confirm_id = "req-1"
        self.session._render(snapshot)
        texts = self._texts()
        self.assertEqual(texts["allow"], loc_dialog_text("simplified_switch", "native_confirm_accept"))
        self.assertEqual(texts["block"], loc_dialog_text("simplified_switch", "native_confirm_cancel"))
        self.assertEqual(texts["status"], loc_dialog_text("simplified_switch", "native_confirm_prompt"))
        self.assertIn(loc_dialog_text("simplified_switch", "native_confirm_permanent"), texts["body"])
        self.assertIn("SHA-256: abc", texts["body"])

    def test_ai_suggestion_is_rendered_in_body(self):
        snapshot = _snapshot(ai={"state": "ready", "verdict": "block", "label": "AI 建议拦截",
                                 "hint": "包含混淆的启动逻辑"})
        self.session._render(snapshot)
        body = self._texts()["body"]
        self.assertIn("AI 建议", body)
        self.assertIn("AI 建议拦截", body)
        self.assertIn("包含混淆的启动逻辑", body)

    def test_resolving_disables_actions_and_shows_processing(self):
        self.session._render(_snapshot(resolving=True))
        texts = self._texts()
        self.assertEqual(texts["status"], loc_dialog_text("simplified_switch", "native_processing"))
        states = {call.args[0]: call.args[1] for call in self.session._enable.call_args_list}
        self.assertFalse(states["allow"])
        self.assertFalse(states["block"])

    def test_cannot_remember_forces_once_mode(self):
        self.session._mode = "permanent"
        self.session._render(_snapshot(can_remember=False))
        self.assertEqual(self.session._mode, "once")
        states = {call.args[0]: call.args[1] for call in self.session._enable.call_args_list}
        self.assertFalse(states["mode_permanent"])
        self.assertFalse(states["mode_temp"])
        self.assertTrue(states["mode_once"])


class NativeThreatTickTests(unittest.TestCase):
    def setUp(self):
        self.session = _session()
        self.session.hwnd = 0
        self.session.api = Mock()
        self.session.api.snapshot.return_value = None

    def _stage(self, ai_state, timeout=5, deadline_offset=-1):
        request = _DecisionRequest("simplified_switch", "title", "body", timeout)
        request.ai = ai_state
        self.session.queue.pending.append(request)
        self.session.queue.take_next()
        request.deadline = time.monotonic() + deadline_offset if deadline_offset is not None else None
        return request

    def test_timeout_without_ai_verdict_returns_to_user(self):
        request = self._stage({"state": "failed", "verdict": "", "reason": ""})
        self.session._tick()
        self.assertTrue(request.timeout_consumed)
        self.assertIsNone(request.deadline)
        self.assertFalse(request.done.is_set())

    def test_classic_timeout_auto_blocks(self):
        request = self._stage(None)
        self.session._tick()
        self.assertTrue(request.done.is_set())
        self.assertEqual(request.choice, "block")

    def test_ai_verdict_executes_on_deadline(self):
        request = self._stage({"state": "ready", "verdict": "allow", "reason": "ok"})
        self.session._tick()
        self.assertTrue(request.done.is_set())
        self.assertEqual(request.choice, "allow")
        self.session.owner.write_log.assert_called_once()


class _FakeRichSession:
    instances = []

    def __init__(self, lang, title, message, timeout, formatter, queue, owner):
        self.queue = queue
        self.owner = owner
        self.lang = lang
        _FakeRichSession.instances.append(self)

    def run(self):
        request = self.queue.active
        self.queue.complete("allow", expected=request)


class _FakeMinimalDialog:
    instances = []

    def __init__(self, title, message, labels, lang=""):
        self.title = title
        self.labels = labels
        _FakeMinimalDialog.instances.append(self)

    def run(self):
        return "block"


class NativeFallbackIntegrationTests(unittest.TestCase):
    def setUp(self):
        _FakeRichSession.instances = []
        _FakeMinimalDialog.instances = []

    def test_owner_present_uses_rich_native_session(self):
        owner = SimpleNamespace(pyas_config={})
        queue = _ThreatPromptQueue(owner=owner)
        queue.__dict__.pop("_native_verdict_prompt", None)
        request = _DecisionRequest("simplified_switch", "文件防护", "正文", None)
        queue.active = request
        with patch.object(PYAS_Dialog, "_NativeThreatDialogSession", _FakeRichSession):
            self.assertEqual(queue._native_verdict_prompt(request), "allow")
        self.assertEqual(len(_FakeRichSession.instances), 1)
        self.assertIs(_FakeRichSession.instances[0].owner, owner)
        self.assertEqual(request.choice, "allow")

    def test_rich_session_failure_falls_back_to_minimal_window(self):
        owner = SimpleNamespace(pyas_config={})

        class _Boom(_FakeRichSession):
            def run(self):
                raise RuntimeError("create window failed")

        queue = _ThreatPromptQueue(owner=owner)
        queue.__dict__.pop("_native_verdict_prompt", None)
        request = _DecisionRequest("simplified_switch", "文件防护", "正文", None)
        queue.active = request
        with patch.object(PYAS_Dialog, "_NativeThreatDialogSession", _Boom), \
                patch.object(PYAS_Dialog, "_NativeVerdictDialog", _FakeMinimalDialog):
            self.assertEqual(queue._native_verdict_prompt(request), "block")
        self.assertEqual(len(_FakeMinimalDialog.instances), 1)
        self.assertEqual(_FakeMinimalDialog.instances[0].labels, {"allow": "允许放行", "block": "继续拦截"})


class NativeWebViewShortCircuitTests(unittest.TestCase):
    """WebView2 初始化失败一次后,后续告警直接走原生,不再空等重试阶梯。"""

    def setUp(self):
        _FakeMinimalDialog.instances = []
        _FakeMinimalDialog.result = "block"

    def _request(self):
        return _DecisionRequest("simplified_switch", "文件防护", "正文", None)

    def test_failed_webview_marks_queue_and_next_request_skips_retries(self):
        attempts = []

        def broken_factory(*a, **kw):
            attempts.append(1)
            raise RuntimeError("Threat window UI failed to initialize")

        notify = Mock()
        queue = _ThreatPromptQueue(session_factory=broken_factory, failure_notify=notify,
                                   retry_delays=(0, 0.01))
        self.assertFalse(queue.webview_unavailable)
        first, second = self._request(), self._request()
        try:
            with patch.object(PYAS_Dialog, "_NativeThreatDialogSession", _FakeRichSession), \
                    patch.object(queue, "_native_verdict_prompt", return_value="block") as native, \
                    patch.object(PYAS_Dialog, "_NativeVerdictDialog", _FakeMinimalDialog):
                queue.submit(first)
                self.assertEqual(len(attempts), 2)
                self.assertTrue(queue.webview_unavailable)
                self.assertEqual(notify.call_count, 1)
                self.assertEqual(native.call_count, 1)

                # 第二条:不再尝试 WebView(attempts 不增加),也不再重复失败回执
                queue.submit(second)
                self.assertEqual(len(attempts), 2)
                self.assertEqual(notify.call_count, 1)
                self.assertEqual(native.call_count, 2)
        finally:
            queue.close()

    def test_successful_webview_does_not_latch_fallback(self):
        class _OkSession:
            hwnd = 0

            def __init__(self, *a, **kw):
                self.ready = threading.Event()

            def run(self):
                return None

        queue = _ThreatPromptQueue(session_factory=_OkSession, retry_delays=(0,))
        try:
            queue.submit(self._request())
            self.assertFalse(queue.webview_unavailable)
        finally:
            queue.close()


class NativeFalsePositiveDialogTests(unittest.TestCase):
    def test_collect_reads_checked_scope_reason_and_note(self):
        dialog = _NativeFalsePositiveDialog("id", {"button": "误报"}, "simplified_switch")
        dialog._scope_controls = [("file_rule", 1), ("file", 2)]
        dialog._reason_controls = [("dev_tool", 3), ("other", 4)]
        dialog._note_hwnd = 5
        user32 = Mock()
        user32.SendMessageW.side_effect = lambda hwnd, msg, wp, lp: 1 if hwnd in (2, 4) else 0
        with patch.object(_NativeFalsePositiveDialog, "user32", new=user32), \
                patch.object(_NativeFalsePositiveDialog, "_window_text", return_value="  note  "):
            self.assertEqual(dialog._collect(), ("file", "other", "note"))


if __name__ == "__main__":
    unittest.main()
