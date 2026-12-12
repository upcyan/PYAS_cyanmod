"""AI 建议接入测试:不启动杀毒引擎,不发起真实网络请求。"""
import threading
import time
import unittest
from unittest.mock import Mock, patch

from PYAS_AI import parse_ai_verdict
from PYAS_Dialog import (
    DialogMixin, _DecisionRequest, _ThreatPromptQueue, _WebThreatDialogSession,
    ai_deadline_choice, ai_snapshot_view,
)


class ConfigApp(DialogMixin):
    def __init__(self, **config):
        self.lock_config = threading.RLock()
        self.pyas_config = {
            'ai_assist_switch': False,
            'ai_base_url': 'http://ai.local/v1',
            'ai_api_key': '',
            'ai_model': 'test-model',
            **config,
        }

    def _ai_endpoint_config(self):
        # 与 AIMixin 同语义的简化版:测试密钥仍走明文字段
        return (
            str(self.pyas_config.get('ai_base_url', '')).strip().rstrip('/'),
            str(self.pyas_config.get('ai_model', '')).strip(),
            str(self.pyas_config.get('ai_api_key', '')).strip(),
        )


class ParseVerdictTests(unittest.TestCase):
    def test_plain_and_fenced_json(self):
        self.assertEqual(parse_ai_verdict('{"verdict":"block","reason":"r"}'),
                         {"verdict": "block", "reason": "r"})
        self.assertEqual(parse_ai_verdict('```json\n{"verdict":"allow","reason":"ok"}\n```'),
                         {"verdict": "allow", "reason": "ok"})

    def test_invalid_inputs_return_none(self):
        for content in (None, 123, '', 'no json here', '{"verdict":"delete","reason":"r"}',
                        '{"verdict":"allow"', '{"verdict":"allow","reason":}'):
            self.assertIsNone(parse_ai_verdict(content))

    def test_surrounding_noise_is_tolerated(self):
        self.assertEqual(parse_ai_verdict('Verdict: {"verdict":"block","reason":"r"} done'),
                         {"verdict": "block", "reason": "r"})

    def test_reason_is_trimmed_text(self):
        parsed = parse_ai_verdict('{"verdict":"allow","reason":"  padded  "}')
        self.assertEqual(parsed['reason'], 'padded')


class StarterTests(unittest.TestCase):
    def test_disabled_without_assist_or_model(self):
        app = ConfigApp()
        request = _DecisionRequest('english_switch', 't', 'm', None)
        app._threat_queue = _ThreatPromptQueue()
        app._start_ai_suggestion(request)
        self.assertEqual(request.ai['state'], 'unavailable')

        app2 = ConfigApp(ai_assist_switch=True, ai_model='')
        request2 = _DecisionRequest('english_switch', 't', 'm', None)
        app2._threat_queue = _ThreatPromptQueue()
        app2._start_ai_suggestion(request2)
        self.assertEqual(request2.ai['state'], 'unavailable')

    def test_worker_sets_ready_and_failed_without_resolving(self):
        app = ConfigApp(ai_assist_switch=True)
        queue = _ThreatPromptQueue()
        ready = _DecisionRequest('english_switch', 't', 'm', None)
        with patch('PYAS_Dialog.request_ai_verdict_cached',
                   return_value={'verdict': 'allow', 'reason': 'legit updater'}) as mocked:
            app._ai_suggestion_worker(queue, ready, 'http://ai.local/v1', 'test-model', '')
            detail = mocked.call_args[0][6]
        self.assertIn('Message:', detail)
        self.assertEqual(ready.ai, {'state': 'ready', 'verdict': 'allow', 'reason': 'legit updater'})
        # LLM 成功也绝不代替用户裁决:请求保持未决、默认拦截
        self.assertFalse(ready.done.is_set())
        self.assertEqual(ready.choice, 'block')

        failed = _DecisionRequest('english_switch', 't', 'm', None)
        with patch('PYAS_Dialog.request_ai_verdict_cached', return_value=None):
            app._ai_suggestion_worker(queue, failed, 'http://ai.local/v1', 'test-model', '')
        self.assertEqual(failed.ai['state'], 'failed')
        self.assertFalse(failed.done.is_set())
        self.assertEqual(failed.choice, 'block')
        queue.close()

    def test_worker_skips_already_decided_request(self):
        app = ConfigApp(ai_assist_switch=True)
        queue = _ThreatPromptQueue()
        request = _DecisionRequest('english_switch', 't', 'm', None)
        request.done.set()
        with patch('PYAS_Dialog.request_ai_verdict_cached') as mocked:
            app._ai_suggestion_worker(queue, request, 'http://ai.local/v1', 'test-model', '')
        mocked.assert_not_called()
        self.assertIsNone(request.ai)
        queue.close()

    def test_starter_reads_key_via_decrypted_endpoint_config(self):
        """密钥以 DPAPI 密文落盘后明文字段恒空:发起分析必须走 _ai_endpoint_config,
        直读 ai_api_key 会以空密钥发请求被服务端 401 拒绝(「AI 建议不可用」的根因)。"""
        app = ConfigApp(ai_assist_switch=True, ai_delay_switch=False)
        app._ai_endpoint_config = lambda: ('http://ai.local/v1', 'test-model', 'sk-decrypted')
        captured = {}
        app._spawn_ai_worker = lambda q, r, b, m, k: captured.update(api_key=k)
        request = _DecisionRequest('english_switch', 't', 'm', None)
        app._threat_queue = _ThreatPromptQueue()
        app._start_ai_suggestion(request)
        self.assertEqual(captured.get('api_key'), 'sk-decrypted')
        app._threat_queue.close()

    def test_queue_starts_analysis_once_not_for_followers(self):
        starter = Mock()
        displayed = threading.Event()
        release = threading.Event()
        class HeldSession:
            hwnd = None
            def run(self):
                displayed.set()
                release.wait(3)
        # Deduplication must not race a real native window failing/closing on a test host.
        queue = _ThreatPromptQueue(ai_starter=starter, session_factory=lambda *a, **kw: HeldSession())
        request = _DecisionRequest('english_switch', 't', 'm', None, dedup_key=('k', 1))
        follower = _DecisionRequest('english_switch', 't', 'm', None, dedup_key=('k', 1))
        threads = []
        try:
            first = threading.Thread(target=queue.submit, args=(request,))
            threads.append(first)
            first.start()
            self.assertTrue(displayed.wait(2))
            self.assertEqual(starter.call_count, 1)
            second = threading.Thread(target=queue.submit, args=(follower,))
            threads.append(second)
            second.start()
            with queue.condition:
                # 合并语义(3acfbf6)下 follower 并入 active 而非单独入队,
                # count 有意不重复计数;等到的是「已合并」这个状态本身。
                self.assertTrue(queue.condition.wait_for(
                    lambda: bool(queue.active and queue.active.followers), timeout=2))
            self.assertEqual(starter.call_count, 1)
        finally:
            queue.close()
            release.set()
            for thread in threads:
                thread.join(2)
                self.assertFalse(thread.is_alive())
            worker = queue.worker
            if worker:
                worker.join(2)
                self.assertFalse(worker.is_alive())


class ThreatWindowRetryTests(unittest.TestCase):
    """威胁窗 WebView2 初始化失败的阶梯重试(实测 2026-12-11:Runtime
    自动更新窗口期三连败,弹窗不可用直接静默隔离)。重试成功则正常
    出窗;三连败才走 failure_notify + 原生裁决。"""

    def _request(self):
        request = _DecisionRequest('english_switch', 't', 'm', None)
        return request

    def test_retry_succeeds_after_transient_failures(self):
        attempts = []
        class FlakyFactory:
            def __init__(self, fail_times):
                self.fail_times = fail_times
            def __call__(self, *a, **kw):
                attempts.append(1)
                if len(attempts) <= self.fail_times:
                    raise RuntimeError('Threat window UI failed to initialize')
                session = Mock()
                session.ready = threading.Event()
                session.run = lambda: None
                return session
        notify = Mock()
        queue = _ThreatPromptQueue(session_factory=FlakyFactory(fail_times=2),
            failure_notify=notify, retry_delays=(0, 0.01, 0.02))
        request = self._request()
        try:
            queue.submit(request)
            self.assertTrue(request.done.wait(3))
            self.assertEqual(len(attempts), 3)
            notify.assert_not_called()
            self.assertEqual(request.choice, 'block')
        finally:
            queue.close()

    def test_all_attempts_fail_falls_back_to_native_verdict(self):
        def broken_factory(*a, **kw):
            raise RuntimeError('Threat window UI failed to initialize')
        notify = Mock()
        queue = _ThreatPromptQueue(session_factory=broken_factory,
            failure_notify=notify, retry_delays=(0, 0.01, 0.02))
        request = self._request()
        try:
            with patch.object(queue, '_native_verdict_prompt', return_value='block') as native:
                queue.submit(request)
                self.assertTrue(request.done.wait(3))
                self.assertEqual(len(notify.call_args_list), 1)
                native.assert_called_once()
        finally:
            queue.close()


class DeadlineChoiceTests(unittest.TestCase):
    def test_ready_verdict_is_applied(self):
        request = _DecisionRequest('english_switch', 't', 'm', None)
        request.ai = {'state': 'ready', 'verdict': 'allow', 'reason': 'ok'}
        self.assertEqual(ai_deadline_choice(request), 'allow')
        request.ai = {'state': 'ready', 'verdict': 'block', 'reason': 'bad'}
        self.assertEqual(ai_deadline_choice(request), 'block')

    def test_no_verdict_defers_to_user_never_allows(self):
        """AI 无结论时返回 None(交回用户自主决策):既不默认放行也不擅自拦截。"""
        for state in (None, {}, {'state': 'failed', 'verdict': '', 'reason': ''},
                      {'state': 'analyzing', 'verdict': '', 'reason': ''},
                      {'state': 'ready', 'verdict': 'maybe', 'reason': ''}):
            request = _DecisionRequest('english_switch', 't', 'm', None)
            request.ai = state
            self.assertIsNone(ai_deadline_choice(request), state)


class TimeoutTests(unittest.TestCase):
    def test_ai_mode_avoids_countdown_without_auto_execute(self):
        # 现行设计:AI 辅助开启即避让超时处理;仅「超时自动执行」二级开关才接管倒计时
        app = ConfigApp(ai_assist_switch=True)
        self.assertIsNone(app.get_interactive_timeout())
        app.pyas_config['ai_auto_execute'] = True
        self.assertEqual(app.get_interactive_timeout(), 60)
        app.pyas_config['ai_auto_execute_timeout'] = 999
        self.assertEqual(app.get_interactive_timeout(), 600)
        app.pyas_config['ai_auto_execute_timeout'] = 1
        self.assertEqual(app.get_interactive_timeout(), 5)

    def test_classic_mode_still_opt_in(self):
        app = ConfigApp()
        self.assertIsNone(app.get_interactive_timeout())
        app.pyas_config['interactive_auto_block'] = True
        self.assertEqual(app.get_interactive_timeout(), 30)
        app.pyas_config['interactive_timeout'] = 999
        self.assertEqual(app.get_interactive_timeout(), 300)
        app.pyas_config['interactive_timeout'] = 1
        self.assertEqual(app.get_interactive_timeout(), 5)


class SnapshotTests(unittest.TestCase):
    def _session(self, lang='english_switch'):
        owner = ConfigApp(theme='black_switch', language=lang)
        queue = _ThreatPromptQueue()
        request = _DecisionRequest(lang, 't', 'm', None)
        queue.pending.append(request)
        queue.take_next()
        session = _WebThreatDialogSession('en', 't', 'm', None, str, queue, owner)
        session.api.ready()
        return queue, request, session

    def test_ready_state_localized(self):
        queue, request, session = self._session()
        request.ai = {'state': 'ready', 'verdict': 'allow', 'reason': 'legit'}
        view = session.api.snapshot()['ai']
        self.assertEqual(view['verdict'], 'allow')
        self.assertEqual(view['label'], 'AI suggests allowing')
        self.assertEqual(view['hint'], 'legit')
        queue.close()

    def test_states_for_failed_and_hidden(self):
        queue, request, session = self._session('simplified_switch')
        request.ai = {'state': 'failed', 'verdict': '', 'reason': ''}
        view = session.api.snapshot()['ai']
        self.assertEqual(view['label'], 'AI 建议不可用')
        self.assertIn('不会自动放行', view['hint'])
        self.assertEqual(view['verdict'], '')

        request.ai = {'state': 'unavailable', 'verdict': '', 'reason': ''}
        self.assertIsNone(session.api.snapshot()['ai'])
        request.ai = None
        self.assertIsNone(session.api.snapshot()['ai'])
        queue.close()

    def test_ai_snapshot_view_is_module_function(self):
        request = _DecisionRequest('english_switch', 't', 'm', None)
        self.assertIsNone(ai_snapshot_view(request))


class AutoExecuteCountdownTests(unittest.TestCase):
    """超时自动执行的倒计时:必须等 AI 出结论才起表,失败回退人工决策。"""

    def _session(self, timeout):
        owner = ConfigApp(theme='black_switch', language='english_switch',
                          ai_assist_switch=True, ai_auto_execute=True)
        queue = _ThreatPromptQueue()
        request = _DecisionRequest('english_switch', 't', 'm', timeout)
        queue.pending.append(request)
        queue.take_next()
        session = _WebThreatDialogSession('en', 't', 'm', timeout, str, queue, owner)
        session.api.ready()
        return queue, request, session

    def test_delay_and_analyzing_never_arm_the_countdown(self):
        for state in ('delay', 'analyzing'):
            queue, request, session = self._session(30)
            request.ai = {'state': state, 'verdict': '', 'reason': '', 'deadline': time.monotonic() + 3}
            self.assertIsNone(session.api.snapshot()['remaining'],
                              f'{state} 阶段不得起表:AI 还没结论')
            queue.close()

    def test_ready_state_arms_the_countdown(self):
        queue, request, session = self._session(30)
        request.ai = {'state': 'ready', 'verdict': 'allow', 'reason': 'ok'}
        remaining = session.api.snapshot()['remaining']
        self.assertIn(remaining, (30, 29), f'就绪后应起表,实际 {remaining}')
        queue.close()

    def test_failed_state_falls_back_to_manual(self):
        queue, request, session = self._session(30)
        request.ai = {'state': 'failed', 'verdict': '', 'reason': ''}
        remaining = session.api.snapshot()['remaining']
        self.assertIn(remaining, (30, 29), '失败也要起表,给一段人工处理窗口')
        # 到点:AI 无结论 → 撤销倒计时,交回人工(不自动拦截、更不自动放行)
        request.deadline = time.monotonic() - 1
        self.assertIsNone(ai_deadline_choice(request), '失败态到点不得自动裁决')
        queue.close()

    def test_classic_auto_block_still_arms_without_ai(self):
        owner = ConfigApp(theme='black_switch', language='english_switch',
                          interactive_auto_block=True)
        owner.pyas_config['interactive_timeout'] = 30
        queue = _ThreatPromptQueue()
        request = _DecisionRequest('english_switch', 't', 'm', 30)
        queue.pending.append(request)
        queue.take_next()
        session = _WebThreatDialogSession('en', 't', 'm', 30, str, queue, owner)
        session.api.ready()
        remaining = session.api.snapshot()['remaining']
        self.assertIn(remaining, (30, 29), '无 AI 参与时保持原自动拦截语义')
        queue.close()


class SetAiStateTests(unittest.TestCase):
    def test_no_late_writes_after_decision(self):
        queue = _ThreatPromptQueue()
        request = _DecisionRequest('english_switch', 't', 'm', None)
        request.done.set()
        queue.set_ai_state(request, {'state': 'ready', 'verdict': 'allow', 'reason': ''})
        self.assertIsNone(request.ai)
        queue.close()




# 测试环境静默化:submit 驱动的真实 worker 不得弹原生 MessageBox
# (威胁窗失败路径现在会走重试+原生裁决兜底, 退化 str 会话三连失败会
# 真的弹窗到桌面;这里统一 stub,显式注入 retry_delays 的用例不受影响)。
_orig_queue_init = _ThreatPromptQueue.__init__


def _quiet_queue_init(self, *args, **kwargs):
    kwargs.setdefault("retry_delays", (0,))
    _orig_queue_init(self, *args, **kwargs)
    self._native_verdict_prompt = lambda request: "block"


_ThreatPromptQueue.__init__ = _quiet_queue_init


if __name__ == '__main__':
    unittest.main()
