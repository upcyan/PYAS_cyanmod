# -*- coding: utf-8 -*-
"""init_engine_thread 引擎就绪握手回归锁。

背景(2026-12-22 首装未弹 UAC 事故):ready 曾只在 `if not first_launch or
policy_authorized:` gate 内赋值,而握手(engine_ready = ready /
window.onEngineReady 推送)写在 try/except 之外 —— 未授权首启跳过 gate 后,
握手处抛 UnboundLocalError,整个引擎线程死亡。后果:onEngineReady 永不推送,
first_launch 永远卡 true,首启流程、策略向导与提权闭环全部失效(用户侧表
现为实防治终未开启、从不出现 UAC 提权弹窗)。

三条边都必须成立:
  - 函数入口先绑定 ready = False(try 外的握手必须总能拿到真实结果);
  - ready = True 位于 try 体顶层(不嵌套在 gate 的 if 里)—— 引擎本体
    (规则/引擎文件)加载完成即算 ready,与防护线程是否随启动拉起无关;
  - try 之后必须用 ready 完成 engine_ready 握手,保证任何路径都有结果可推。
"""
import ast
import io
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _assign_names(statement):
    if not isinstance(statement, ast.Assign):
        return []
    return [target.id for target in statement.targets if isinstance(target, ast.Name)]


class EngineReadyHandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = io.open(
            os.path.join(ROOT, 'PYAS_Scanner.py'), encoding='utf-8').read()
        tree = ast.parse(source)
        cls.function = next((
            node for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == 'init_engine_thread'
        ), None)
        if cls.function is None:
            raise AssertionError('PYAS_Scanner.py 里找不到 init_engine_thread')

    def test_ready_is_bound_false_before_try(self):
        """入口先绑定失败值:未授权首启不再 UnboundLocalError 砸线程。"""
        body = self.function.body
        self.assertTrue(body, 'init_engine_thread 函数体为空')
        first = body[0]
        self.assertIsInstance(
            first, ast.Assign, 'init_engine_thread 首条语句必须是 ready = False')
        self.assertIn('ready', _assign_names(first), '首条语句必须绑定 ready')
        self.assertIsInstance(first.value, ast.Constant, 'ready 初值必须是常量')
        self.assertIs(first.value.value, False, 'ready 初值必须是 False')

    def test_ready_true_sits_at_try_top_level(self):
        """引擎本体就绪即 ready:gate(首启未授权)跳过不得吞掉赋值。"""
        try_node = next(
            (node for node in self.function.body if isinstance(node, ast.Try)), None)
        self.assertIsNotNone(try_node, 'init_engine_thread 必须包含 try 块')
        for statement in try_node.body:
            if 'ready' in _assign_names(statement):
                self.assertIsInstance(statement.value, ast.Constant)
                self.assertIs(
                    statement.value.value, True,
                    'try 体顶层的 ready 赋值必须是 True')
                return
        self.fail('ready = True 必须位于 try 体顶层,不得嵌套在 gate 的 if 里'
                  '(嵌套会让未授权首启跳过赋值,握手处 UnboundLocalError)')

    def test_handshake_consumes_ready_after_try(self):
        """try 之后必须用 ready 完成 engine_ready 握手。"""
        started = False
        for node in self.function.body:
            if isinstance(node, ast.Try):
                started = True
                continue
            if not started:
                continue
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Assign)
                        and any(isinstance(target, ast.Attribute)
                                and target.attr == 'engine_ready'
                                for target in sub.targets)
                        and isinstance(sub.value, ast.Name)
                        and sub.value.id == 'ready'):
                    return
        self.fail('try 之后必须有 engine_ready = ready 形式的握手赋值')


if __name__ == '__main__':
    unittest.main()
