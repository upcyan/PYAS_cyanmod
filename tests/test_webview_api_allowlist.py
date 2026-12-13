# -*- coding: utf-8 -*-
"""WEBVIEW_API_METHODS 暴露白名单的双向契约。

背景(2026-12-12/13 两起事故):
  1. 名单混入了弹窗窗口的方法(report_false_positive 定义在 DialogMixin 上),
     expose 的 getattr 直接把启动砸了;
  2. 名单漏了窗口几何方法(set_window_rect/begin_window_resize/window_rect/
     resize_debug)—— 缩放处理器经别名(bridge = window.pywebview?.api)访问,
     简单的 `api.名字` 提取看不见它们,拖拽边缘静默失效。

两条边都必须成立:
  - 白名单 ⊆ WindowAPI 真实方法面(每个名字都能 getattr);
  - 前端调用面 ⊆ 白名单(主窗页面调用的每个桥方法都被 expose;直接
    `pywebview.api?.x` 与别名(bridge=/api=)访问都要识别)。
"""
import io
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# threat/notify 是独立弹窗窗口,各自挂专用 js_api,不经主窗白名单;
# 桥对象与 pywebview Window 的内部成员不是桥方法。
_NOT_BRIDGE_METHODS = {
    'decide', 'dismiss',              # 弹窗窗口 API
    '__pyas_js', '_js', '_jsApiCallback', '__pyasMoveCoalesced',
    'ready', 'snapshot', 'resize', 'set_focus', 'then', 'catch',
}

_FRONTEND_FILES = [
    # 只扫主窗页面:threat.html/notify.html 是独立弹窗窗口,各自挂专用
    # js_api —— 它们的方法(如 report_false_positive)混进主窗白名单正是
    # 2026-12-12 启动崩溃的成因,绝不能纳入本校验的调用面。
    'Interface/static/js/main.js',
    'Interface/static/js/policy.js',
    'Interface/templates/index.html',
]


def _frontend_api_calls():
    """主窗前端源码里的桥方法名集合(含 bridge=/api= 别名访问)。"""
    calls = set()
    for rel in _FRONTEND_FILES:
        text = io.open(os.path.join(ROOT, rel), encoding='utf-8', errors='ignore').read()
        # 直接形态:window.pywebview.api?.x / pywebview.api.x
        calls |= set(re.findall(r'pywebview\.api\??\.(\w+)', text))
        # 别名形态:const bridge/api = window.pywebview?.api 之后的成员访问。
        # 只认「别名紧跟成员、成员后跟 ( 或行尾属性读」两种写法,避免把
        # api.github.com 这类 URL 字面量当方法调用。
        for alias in ('bridge', 'api'):
            if not re.search(r'(?:const|let|var)\s+%s\s*=\s*window\.pywebview' % alias, text):
                continue
            calls |= set(re.findall(r'\b%s\??\.\s*(\w+)\s*\(' % alias, text))
            calls |= set(re.findall(r'typeof\s+%s\??\.\s*(\w+)' % alias, text))
            calls |= set(re.findall(r'typeof\s+%s\??\.\w+\s*===?\s*[\'"]function[\'"]' % alias, text) and set())
    return calls


class WebviewApiAllowlistTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = io.open(os.path.join(ROOT, 'PYAS.py'), encoding='utf-8').read()
        match = re.search(r'WEBVIEW_API_METHODS = \((.*?)\n\)', source, re.S)
        cls.allow = set(re.findall(r'"([A-Za-z_]+)"', match.group(1)))

    def test_allowlist_is_sorted_unique_and_nonempty(self):
        source = io.open(os.path.join(ROOT, 'PYAS.py'), encoding='utf-8').read()
        names = re.findall(r'"([A-Za-z_]+)"', re.search(
            r'WEBVIEW_API_METHODS = \((.*?)\n\)', source, re.S).group(1))
        self.assertTrue(names, '白名单没解析到任何条目')
        self.assertEqual(len(names), len(set(names)), '白名单有重复条目')
        self.assertEqual(names, sorted(names), '白名单应保持字母序,便于对账')

    def test_every_entry_exists_on_window_api(self):
        """启动崩溃回归锁:名单里任何一个 getattr 不到的名字都会砸掉启动。"""
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            'pyas_allowlist_check', os.path.join(ROOT, 'PYAS.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        missing = [name for name in sorted(self.allow)
                   if not hasattr(module.WindowAPI, name)]
        self.assertEqual(missing, [], '白名单里这些方法不在 WindowAPI 上: %s' % missing)

    def test_frontend_calls_are_all_exposed(self):
        """边缘缩放失效回归锁:前端调用的每个桥方法都必须在白名单里。
        回归样本:set_window_rect/begin_window_resize/window_rect 经
        `bridge = window.pywebview?.api` 别名访问,简单提取看不见它们。"""
        calls = _frontend_api_calls() - _NOT_BRIDGE_METHODS
        missing = sorted(calls - self.allow)
        self.assertEqual(missing, [], '前端调用了但白名单没暴露: %s' % missing)

    def test_window_geometry_methods_are_exposed(self):
        """边缘缩放的四个桥方法显式在册(独立于调用面提取,防提取失效)。"""
        for name in ('window_rect', 'set_window_rect', 'begin_window_resize', 'resize_debug'):
            self.assertIn(name, self.allow)


if __name__ == '__main__':
    unittest.main()
