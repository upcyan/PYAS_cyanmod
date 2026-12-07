"""扫描句柄不得阻塞下载器收尾改名(Edge「另一程序正在使用此文件」回归)。

真实内核语义:共享模式决定别人能否改名/删除。共享读但不共享删除时,
os.replace 会报 ERROR_SHARING_VIOLATION —— 浏览器下载完立刻把 Temp 里的
临时文件改名成正式文件名,于是用户点「打开」看到失败。修法是共享删除、
保留「不共享写」:内容在哈希期间不可被改写,重命名/删除仍然可用。
"""
import ctypes
import os
import tempfile
import threading
import time
import unittest

from PYAS_FileTrust import shared_read
from PYAS_Realtime import RealtimeMixin


class GateHarness(RealtimeMixin):
    """只提供 _acquire_file_scan_gate 需要的内核句柄。"""

    def __init__(self):
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


RENAME_RETRY_SECONDS = 2.0


def rename_in_thread(source, target):
    """在另一个线程改名,返回 (成功?, 最后一次错误)。

    %TEMP% 正被本机常驻的 PYAS 实时防护监视:旧版本(只共享读)会在扫描期间
    短暂锁住刚写的文件,所以这里按真实用户场景重试。真正的问题是"永久挡
    改名"——旧实现两秒内一次也成功不了,修好后最多等一个扫描窗口。
    """
    outcome = {}

    def run():
        deadline = time.monotonic() + RENAME_RETRY_SECONDS
        while True:
            try:
                os.replace(source, target)
                outcome["ok"] = True
                return
            except OSError as error:
                outcome["ok"] = False
                outcome["error"] = error
                if time.monotonic() >= deadline:
                    return
                time.sleep(0.05)

    worker = threading.Thread(target=run)
    worker.start()
    worker.join(RENAME_RETRY_SECONDS + 10)
    if worker.is_alive():
        raise AssertionError("rename blocked indefinitely")
    return outcome


@unittest.skipUnless(os.name == "nt", "requires real Windows sharing semantics")
class ScanShareModeTests(unittest.TestCase):
    def setUp(self):
        self.host = GateHarness()
        self.directory = tempfile.mkdtemp()
        self.source = os.path.join(self.directory, "download.tmp")
        with open(self.source, "wb") as stream:
            stream.write(b"x" * 64)

    def tearDown(self):
        for name in os.listdir(self.directory):
            try:
                os.remove(os.path.join(self.directory, name))
            except OSError:
                pass
        try:
            os.rmdir(self.directory)
        except OSError:
            pass

    def test_gate_allows_downloader_rename(self):
        gate, error = self.host._acquire_file_scan_gate(self.source)
        self.assertTrue(gate, f"gate open failed: {error}")
        try:
            outcome = rename_in_thread(self.source, os.path.join(self.directory, "final.exe"))
        finally:
            self.host.kernel32.CloseHandle(gate)
        self.assertTrue(outcome["ok"], f"rename was blocked: {outcome.get('error')}")

    def test_gate_still_denies_writers(self):
        gate, error = self.host._acquire_file_scan_gate(self.source)
        self.assertTrue(gate, f"gate open failed: {error}")
        try:
            with self.assertRaises(OSError) as caught:
                with open(self.source, "ab"):
                    pass
        finally:
            self.host.kernel32.CloseHandle(gate)
        self.assertEqual(caught.exception.errno, 13)

    def test_hash_read_allows_downloader_rename(self):
        with shared_read(self.source) as stream:
            self.assertEqual(len(stream.read(4)), 4)
            outcome = rename_in_thread(self.source, os.path.join(self.directory, "final.exe"))
        self.assertTrue(outcome["ok"], f"rename was blocked: {outcome.get('error')}")


if __name__ == "__main__":
    unittest.main()
