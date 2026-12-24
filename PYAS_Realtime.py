from PYAS_WinAPI import iter_file_notifications
from PYAS_Scheduler import TaskScheduler
from PYAS_Diagnostics import log_exception
from PYAS_Diagnostics import observe_future
import msvcrt
import os
import time
import threading
import queue
import ctypes
import ctypes.wintypes
from PYAS_WinAPI import FILE_NOTIFY_INFORMATION, MEMORY_BASIC_INFORMATION

# 目录监听(ReadDirectoryChangesW)不携带发起方 PID;扫描还要等 0.35s 防抖,弹窗更晚。
# 写入方(尤其 CLI 一次性写文件)那时句柄早就关了,Restart Manager 只能返回空,
# 界面就显示「未识别」。所以在事件刚到的这一刻先抄一份「谁占着它」,按路径缓存。
FILE_OWNER_TTL_SECONDS = 15.0
FILE_OWNER_PROBE_TIMEOUT = 0.35
FILE_OWNER_QUEUE_LIMIT = 512
FILE_OWNER_RECHECK_SECONDS = 2.0

from PYAS_WinAPI import (

    ERROR_LOCK_VIOLATION,
    ERROR_SHARING_VIOLATION,
    FILE_ATTRIBUTE_NORMAL,
    FILE_SCAN_DEBOUNCE_SECONDS,
    FILE_SCAN_RETRY_SECONDS,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    GENERIC_READ,
    INVALID_HANDLE_VALUE,
    OPEN_EXISTING,
    PYAS_PROCESS_NETWORK_ACCESS,
    PYAS_PROCESS_SCAN_ACCESS,
)

from PYAS_LogTexts import LOG_TEXTS as _LT

# 标准 EICAR 测试串:分段保存,否则本文件会被自己的探针命中。
# 它是公开的无害标记,用来验证检测→拦截→隔离整条链路,不属于恶意样本。
EICAR_HEAD = b'X5O!P%@AP[4'
EICAR_TAIL = b'PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
# 标记通常就在文件开头;超过这个体积的文本不再探针,避免退化成通用扫描
EICAR_PROBE_BYTES = 4096


def looks_like_eicar(path):
    """EICAR 是自测标记而不是恶意样本:无论后缀是否在扫描列表里都要放行。

    没有这条旁路时,后缀过滤会把它整份挡在扫描之外——用户按文档建一个
    .txt 写 EICAR 串,防护看起来「毫无反应」,而这恰恰是自测最常见的用法。
    只读很小的文件,因此不会变成第二条全量扫描路径。
    """
    try:
        if os.path.getsize(path) > EICAR_PROBE_BYTES:
            return False
        # 旁路对每个不在后缀表里的小文件都会走到这里(temp 里的 json/lock/log
        # 每天成千上万次)。Python open() 的共享模式不含 FILE_SHARE_DELETE,这几
        # 毫秒的持有窗口会让同文件上的 unlink/rename 撞 EBUSY —— 实测静默锁死
        # ZCode/workbuddy 的 json 锁文件(2026-12-25 排查)。与扫描主路径
        # (_acquire_file_scan_gate)保持一致:共享删除,不放共享写。
        ctypes.set_last_error(0)
        handle = ctypes.windll.kernel32.CreateFileW(
            str(path),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if not handle or handle == INVALID_HANDLE_VALUE:
            return False
        try:
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except OSError:
            ctypes.windll.kernel32.CloseHandle(handle)
            return False
        # fdopen 接管描述符所有权,close 时连带关闭底层句柄
        with os.fdopen(descriptor, 'rb') as stream:
            sample = stream.read(EICAR_PROBE_BYTES)
    except OSError:
        return False
    return EICAR_HEAD in sample and EICAR_TAIL in sample


def file_needs_scan(path, ext_filter, suffixes):
    """后缀过滤 + EICAR 旁路,单独成函数以便直接验证放行/拦下的边界。"""
    if not ext_filter:
        return True

    if os.path.splitext(path)[-1].lower() in suffixes:
        return True

    # 自测标记不在后缀表里也要扫:否则 .txt 的 EICAR 永远进不了扫描队列,
    # 用户按文档自测时看到的是「完全没反应」
    return looks_like_eicar(path)


# 本应用自己的可执行文件。启动器是**每次启动的入口**(快捷方式、自启动、更新
# 都走它),启动器被自己拦下时,用户点开图标看到的就是自己的拦截弹窗。
# 这些名字只在安装目录下才算数,见 is_own_process_image。
OWN_PROCESS_NAMES = frozenset({'pyas.exe', 'pyas_launcher.exe', 'pyas_menu.exe'})


def is_own_process_image(path, install_dir):
    """安装目录下的己方组件不算可疑进程。

    只认「同目录 + 已知文件名」:安装目录归管理员所有,普通用户无法在这里投放
    同名文件;不去放行整棵目录,避免将来目录权限变化时被顺带绕过。
    """
    if not path or not install_dir:
        return False

    candidate = os.path.abspath(path)

    if os.path.normcase(os.path.dirname(candidate)) != os.path.normcase(os.path.abspath(install_dir)):
        return False

    return os.path.basename(candidate).lower() in OWN_PROCESS_NAMES


# 全量重扫的三种触发共用一个动作,但含义与级别不同(此前文案硬编码,
# 队列慢/OS 丢事件/读失败无法区分)。两次全量重扫之间至少间隔 RECOVERY_MIN_INTERVAL,
# 持续高压下背靠背重扫会把仅有的 4 个扫描 worker 长期占死。
# 文案面向终端用户(界面经 i18n 的 log_detail_patterns 本地化),固定句式勿随意改写。
RECOVERY_MIN_INTERVAL = 300
RECOVERY_REASONS = {
    "queue_full": ("INFO", "Too many files changing at once; running a full rescan"),
    "buffer_lost": ("WARN", "File events were dropped during heavy activity; running a full rescan"),
    "watcher_error": ("WARN", "File monitoring hit an error; running a full rescan"),
    # 目录监视句柄可能被外部因素静默失效(读永不返回、也无失败信号),
    # 看门狗发现事件心跳长时间静止时兜底重扫,保证防护不缺席
    "watchdog": ("WARN", "File monitoring stopped responding; running a full rescan"),
}

# 事件心跳静止多久判定句柄失效(兜底重扫触发)
DIR_WATCH_SILENT_SECONDS = 600
# 看门狗巡检周期
DIR_WATCH_HEALTH_INTERVAL = 60


class RealtimeMixin:
    def protect_proc_thread(self):
        with self.lock_proc:
            self.exist_process = self.get_process_list_pids()

        while True:
            with self.lock_config:
                if not self.pyas_config.get("process_switch", False):
                    break

            try:
                time.sleep(0.1)
                cur = self.get_process_list_pids()

                with self.lock_proc:
                    new_pids = cur - self.exist_process
                    self.exist_process = cur

                for pid in new_pids:
                    h = self.kernel32.OpenProcess(PYAS_PROCESS_SCAN_ACCESS, False, pid)

                    if h:
                        with self.lock_config:
                            should_suspend = self.pyas_config.get("suspend_switch", True)

                        suspended = should_suspend and self._suspend_for_scan(h)

                        try:
                            observe_future(
                                self.proc_pool.submit(
                                    self.handle_new_process, pid, h, suspended
                                ),
                                "RealtimeMixin.handle_new_process",
                            )

                        except Exception:
                            log_exception("PYAS_Realtime.RealtimeMixin.protect_proc_thread:39")

                            if suspended:
                                self.ntdll.NtResumeProcess(h)

                                with self.lock_proc:
                                    self.suspended_procs.discard(h)

                            self.kernel32.CloseHandle(h)
            except Exception as e:
                log_exception("PYAS_Realtime.RealtimeMixin.protect_proc_thread:46")
                self.write_log("WARN", "protect_proc_thread", detail=str(e), success=False)

    def _suspend_for_scan(self, handle):
        status = self.ntdll.NtSuspendProcess(handle)
        if status & 0x80000000:
            return False

        with self.lock_proc:
            self.suspended_procs.add(handle)

        return True

    def handle_new_process(self, pid, h=None, suspended=None):
        if suspended is None:
            with self.lock_config:
                suspended = self.pyas_config.get("suspend_switch", True)

        if not h:
            h = self.kernel32.OpenProcess(PYAS_PROCESS_SCAN_ACCESS, False, pid)

            if not h:
                return

            if suspended:
                suspended = self._suspend_for_scan(h)

        try:
            cmdline = self.get_process_cmdline(h)
            process_file = self.get_process_file(h)

            if "-scan" in cmdline and self.path_equal(process_file, self.file_pyas):
                return

            # 己方组件直接放行:否则启动器(每次启动的入口)会被自己的进程防护
            # 暂停并弹窗,更新器同理。finally 会恢复可能已挂起的进程。
            if is_own_process_image(process_file, getattr(self, "path_pyas", "")):
                return

            raw_targets = self.extract_paths_from_cmdline(cmdline)

            if process_file:
                raw_targets.append(process_file)

            all_targets = []

            for p in raw_targets:
                np = self.norm_path(self.device_path_to_drive(p))

                if np and np not in all_targets:
                    all_targets.append(np)

            with self.lock_config:
                ext_filter = self.pyas_config.get("suffix_switch", True)
                suffix = self.pyas_config.get("suffix", [])
                load_switch = self.pyas_config.get("load_switch", True)

            scan_targets = []

            for file_path in all_targets:
                if not file_path or not os.path.isfile(file_path):
                    continue

                if ext_filter and os.path.splitext(file_path)[-1].lower() not in suffix:
                    continue

                if self.is_in_whitelist(file_path):
                    continue

                if (
                    process_file
                    and process_file.lower().endswith("explorer.exe")
                    and "/select" in cmdline.lower()
                ):
                    continue

                scan_targets.append(file_path)

            if not scan_targets:
                return

            virus_found = False

            for file_path in scan_targets:
                result = self.safe_scan_engine(file_path)
                self.cloud_check(file_path)

                if result:
                    if self.request_block_decision("Process Block", source=file_path, pid=pid, detection=result):
                        self._terminate_process_handle(h, pid=pid)
                        self.write_log(
                            "BLOCK",
                            "Process Block",
                            pid=pid,
                            source=file_path,
                            file_hash=self.calc_file_hash(file_path),
                        )
                    else:
                        self.write_log("INFO", "Process Allow", pid=pid, source=file_path)

                    virus_found = True
                    break

            if not virus_found and load_switch:
                hidden_virus = self.scan_process_memory(pid, h, include_result=True)

                if hidden_virus:
                    hidden_virus_path, hidden_detection = hidden_virus
                    if self.request_block_decision(
                        "Process DLL Block", source=hidden_virus_path, pid=pid, detection=hidden_detection
                    ):
                        self._terminate_process_handle(h, pid=pid)
                        self.write_log(
                            "BLOCK",
                            "Process DLL Block",
                            pid=pid,
                            source=hidden_virus_path,
                            file_hash=self.calc_file_hash(hidden_virus_path),
                        )
                    else:
                        self.write_log(
                            "INFO", "Process DLL Allow", pid=pid, source=hidden_virus_path
                        )

        finally:
            if suspended:
                try:
                    self.ntdll.NtResumeProcess(h)
                except Exception:
                    log_exception("PYAS_Realtime.RealtimeMixin.handle_new_process:123")
                    pass

                with self.lock_proc:
                    self.suspended_procs.discard(h)

            try:
                self.kernel32.CloseHandle(h)
            except Exception:
                log_exception("PYAS_Realtime.RealtimeMixin.handle_new_process:129")
                pass

    def scan_process_memory(self, pid, h_process, include_result=False):
        scanned_paths = set()
        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        system_dir = self.path_system.lower()

        buf = ctypes.create_unicode_buffer(1024)
        max_address = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF

        with self.lock_config:
            ext_filter = self.pyas_config.get("suffix_switch", True)
            suffix = self.pyas_config.get("suffix", [])

        try:
            while address < max_address and self.kernel32.VirtualQueryEx(
                h_process, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
            ):
                if mbi.State == 0x1000 and mbi.Type == 0x1000000:
                    if self.psapi.GetMappedFileNameW(
                        h_process, ctypes.c_void_p(address), buf, 1024
                    ):

                        raw_path = buf.value

                        if raw_path.startswith("\\"):
                            raw_path = self.device_path_to_drive(raw_path)

                        file_path = self.norm_path(raw_path)

                        if (
                            file_path
                            and file_path not in scanned_paths
                            and self.path_system not in file_path
                        ):

                            scanned_paths.add(file_path)
                            file_path_lower = file_path.lower()

                            if not file_path_lower.startswith(
                                system_dir
                            ) and not self.is_in_whitelist(file_path):
                                ext = os.path.splitext(file_path_lower)[-1]

                                if ext != ".exe" and (not ext_filter or ext in suffix):
                                    result = self.safe_scan_engine(file_path)
                                    if result:
                                        return (file_path, result) if include_result else file_path

                                    self.cloud_check(file_path)

                if mbi.RegionSize == 0:
                    break

                address += mbi.RegionSize

        finally:
            scanned_paths.clear()

        return None

    def _cancel_dir_handle(self):
        """中止挂起读并关闭当前监视句柄,置 None(不区分停止与自愈)。"""
        with self.lock_file_ops:
            handle = getattr(self, "h_dir_file", None)
            self.h_dir_file = None

        if not handle:
            return

        cancel = self.kernel32.CancelIoEx
        cancel.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p]
        cancel.restype = ctypes.wintypes.BOOL
        cancel(ctypes.wintypes.HANDLE(handle), None)
        self.kernel32.CloseHandle(ctypes.wintypes.HANDLE(handle))

    def stop_dir_watcher(self):
        """外部停止目录监视:置停止标志再中止句柄。

        同步 ReadDirectoryChangesW 挂起期间直接 CloseHandle 会让读永久挂起
        (线程卡在内核等待、句柄失效后事件永久丢失),必须先 CancelIoEx。
        停止标志阻止线程的自愈重开把监视重新拉起来。"""
        self._dir_watcher_stopped = True
        self._cancel_dir_handle()

    def dir_watch_health_thread(self, interval=DIR_WATCH_HEALTH_INTERVAL,
                                silent_seconds=DIR_WATCH_SILENT_SECONDS):
        """目录监视看门狗:事件心跳静止超时即兜底全量重扫。

        同步 Read 的句柄被外部因素静默失效时(阻塞不返回、也无失败信号),
        事件管线整体缺席;兜底重扫保证防护不缺席,同时 WARN 留痕。"""
        while True:
            with self.lock_config:
                if (
                    self.closing
                    or self._dir_watcher_stopped
                    or not self.pyas_config.get("document_switch", False)
                ):
                    return

            time.sleep(interval)

            if self._dir_watcher_stopped or self.closing:
                return

            silent_for = time.monotonic() - getattr(self, "_dir_watch_beat", 0)

            if silent_for >= silent_seconds:
                self.write_log(
                    "WARN",
                    "File Watcher",
                    detail=self._loc(_LT["watcher_idle_rescan"]).format(int(silent_for)),
                    success=False,
                )
                self._schedule_recovery("watchdog")

    def protect_file_thread(self):
        # WindowAPI 等宿主类不预置这些属性,旧实现全程 getattr 防御;
        # 重写后本方法与关闭路径都走直接引用,入口先归一化并清停止标志
        self.h_dir_file = getattr(self, "h_dir_file", None)
        self._dir_watcher_stopped = False
        self._dir_watch_beat = time.monotonic()

        with self.lock_file_ops:
            if self.h_dir_file:
                return

        health = getattr(self, "_dir_watch_health", None)

        if not health or not health.is_alive():
            self._dir_watch_health = threading.Thread(
                target=self.dir_watch_health_thread,
                daemon=True,
                name="PYAS.dir_watch_health",
            )
            self._dir_watch_health.start()

        # 1MB 吃住突发写入,把 overflowed 从「一次截图就可能触发」压回罕见路径
        buffer = ctypes.create_string_buffer(1048576)
        temp_prefix = os.path.normcase(self.path_temp)

        if not temp_prefix.endswith(os.sep):
            temp_prefix += os.sep

        while True:
            with self.lock_config:
                if (
                    self.closing
                    or self._dir_watcher_stopped
                    or not self.pyas_config.get("document_switch", False)
                ):
                    break

            # 句柄生命周期归本线程所有:每次循环确保句柄在,失效则重开(自愈)
            with self.lock_file_ops:
                if self.h_dir_file is None:
                    if self._dir_watcher_stopped:
                        break

                    hDir = self.kernel32.CreateFileW(
                        self.path_user, 0x0001, 0x00000007, None, 3, 0x02000000, None
                    )

                    if not hDir or hDir == -1:
                        log_exception("PYAS_Realtime.RealtimeMixin.protect_file_thread:open")
                        self.write_log(
                            "WARN",
                            "File Watcher",
                            detail=self._loc(_LT["watcher_unavailable"]).format(self.path_user),
                            success=False,
                        )
                        time.sleep(5)
                        continue

                    self.h_dir_file = hDir
                    self.write_log(
                        "INFO",
                        "File Watcher",
                        detail=self._loc(_LT["watcher_on"]),
                    )

            bytes_returned = ctypes.wintypes.DWORD()
            res = self.kernel32.ReadDirectoryChangesW(
                self.h_dir_file,
                buffer,
                ctypes.sizeof(buffer),
                True,
                0x0000001F,
                ctypes.byref(bytes_returned),
                None,
                None,
            )

            if not res:
                # 995 = ERROR_OPERATION_ABORTED(stop_dir_watcher 的外部停止);
                # 其余为句柄真失效:记日志、冷却后自愈重开
                if ctypes.get_last_error() == 995 and self._dir_watcher_stopped:
                    break

                with self.lock_config:
                    enabled = self.pyas_config.get("document_switch", False)

                if not enabled or self.closing:
                    break

                log_exception("PYAS_Realtime.RealtimeMixin.protect_file_thread:230")
                self._schedule_recovery("watcher_error")
                self._cancel_dir_handle()
                time.sleep(1)
                continue

            if bytes_returned.value == 0:
                # 内核说缓冲区溢出、事件已丢失:必须重扫,且这是 WARN 级信号
                self._schedule_recovery("buffer_lost")
                continue

            # 事件心跳:看门狗据此判断句柄是否被静默失效
            self._dir_watch_beat = time.monotonic()

            # 后缀过滤配置按「批」读取一次:原先每个文件事件都拿一次全局
            # lock_config,配置写盘持锁时 watcher 停止消费,内核缓冲区一涨满
            # 就报 buffer overflowed(截图等突发写入最易触发),只能靠重扫兜底
            with self.lock_config:
                ext_filter = self.pyas_config.get("suffix_switch", True)
                suffix = self.pyas_config.get("suffix", [])

            try:
                for action, raw_filename in iter_file_notifications(
                    buffer, bytes_returned.value
                ):
                    if raw_filename and action in [1, 3, 5]:
                        file_path = self.norm_path(
                            os.path.join(self.path_user, raw_filename), must_exist=True
                        )

                        if file_path and not self.is_in_whitelist(file_path):
                            norm_path = os.path.normcase(file_path)

                            if not (
                                norm_path.startswith(temp_prefix)
                                and norm_path[len(temp_prefix) :].startswith("_mei")
                            ):
                                if file_needs_scan(file_path, ext_filter, suffix):
                                    # 这条反查必须赶在防抖+扫描之前,晚了句柄就没了
                                    self._remember_file_owner(file_path)
                                    self._queue_file_scan(file_path)
            except ValueError:
                log_exception("PYAS_Realtime.RealtimeMixin.protect_file_thread:parse")
                self._schedule_recovery("watcher_error")

        # 退出:读已返回,直接关句柄
        with self.lock_file_ops:
            if getattr(self, "h_dir_file", None):
                self.kernel32.CloseHandle(ctypes.wintypes.HANDLE(self.h_dir_file))
                self.h_dir_file = None

    def _cancel_pending_file_tasks(self, task_name=None, target_path=None):
        scheduler = getattr(self, "file_scheduler", None)

        if scheduler is None:
            return

        target = os.path.normcase(target_path) if target_path else None
        prefix = target + os.sep if target else None
        scheduler.cancel(
            lambda key: (not task_name or key[0] == task_name)
            and (not target or key[1] == target or key[1].startswith(prefix))
        )

    def _cancel_pending_file_scans(self):
        self._cancel_pending_file_tasks("scan")

    def _schedule_file_task(self, task_name, file_path, callback, delay):
        with self.lock_file_ops:
            if self.closing:
                return False

            if getattr(self, "file_scheduler", None) is None:
                self.file_scheduler = TaskScheduler(self._recover_file_tasks)

            scheduler = self.file_scheduler

        return scheduler.schedule(
            (task_name, os.path.normcase(file_path)),
            delay,
            callback,
            (file_path,),
            critical=task_name in ("delete", "lock", "verify"),
        )

    def _recover_file_tasks(self, reason="queue_full"):
        level, detail = RECOVERY_REASONS.get(reason, RECOVERY_REASONS["queue_full"])
        self.write_log(
            level,
            "File Event Recovery",
            detail=detail,
            success=(level == "INFO"),
        )

        try:
            with self.lock_config:
                quarantined = list(self.pyas_config.get("quarantine", []))

            for entry in quarantined:
                if self.closing:
                    return

                path = entry.get("file") if isinstance(entry, dict) else entry

                if path:
                    self._lock_file(path, True, quiet=True)

            for file_path, _ in self.yield_files(self.path_user):
                with self.lock_config:
                    enabled = self.pyas_config.get("document_switch", False)
                    ext_filter = self.pyas_config.get("suffix_switch", True)
                    suffix = self.pyas_config.get("suffix", [])

                if self.closing or not enabled:
                    break

                # yield_files 可能产出 None 路径(目录枚举竞态,实测 2026-11-14
                # normcase(None) TypeError 把恢复任务线程炸掉)
                if not file_path:
                    continue

                if self.is_in_whitelist(file_path):
                    continue

                norm_path = os.path.normcase(file_path)
                temp_prefix = os.path.normcase(self.path_temp).rstrip(os.sep) + os.sep

                if norm_path.startswith(temp_prefix) and norm_path[len(temp_prefix) :].startswith(
                    "_mei"
                ):
                    continue

                if not ext_filter or os.path.splitext(norm_path)[-1] in suffix:
                    self.handle_new_file(file_path)
        finally:
            # 冷却锚点在"跑完"而不是"开始":跑很久期间的新触发已在 _schedule_recovery
            # 里被合并,跑完后才重新计时
            with self.lock_file_ops:
                self._recovery_scheduled = False
                self._recovery_last_done = time.monotonic()

    def _schedule_recovery(self, reason):
        """合并 + 冷却地调度一次全量重扫。

        - 已有重扫排队(键相同,调度器本来也会合并)→ 直接跳过,不重置到期时间;
        - 距上次跑完不足 RECOVERY_MIN_INTERVAL → 延后到间隔满再跑,避免背靠背。
        """
        with self.lock_file_ops:
            if getattr(self, "_recovery_scheduled", False):
                return False

            self._recovery_scheduled = True
            last_done = getattr(self, "_recovery_last_done", 0.0)
            delay = max(0.0, RECOVERY_MIN_INTERVAL - (time.monotonic() - last_done))

        if not self._schedule_file_task(
            "recovery", self.path_user, lambda _: self._recover_file_tasks(reason), delay
        ):
            with self.lock_file_ops:
                self._recovery_scheduled = False

            return False

        return True

    def _file_owner_state(self):
        """懒初始化反查队列:一个后台线程消费,避免每个事件都开线程。"""
        lock = getattr(self, '_file_owner_lock', None)

        if lock is None:
            lock = threading.Lock()
            self._file_owner_lock = lock
            self._file_owner_cache = {}      # normcase(path) -> (pid, name, monotonic)
            self._file_owner_pending = set()
            self._file_owner_queue = queue.Queue(maxsize=FILE_OWNER_QUEUE_LIMIT)
            worker = threading.Thread(target=self._file_owner_worker, daemon=True,
                                      name='PYAS.FileOwnerProbe')
            self._file_owner_thread = worker
            worker.start()

        return lock

    def _file_owner_worker(self):
        while True:
            path = self._file_owner_queue.get()

            if path is None:
                return

            try:
                from PYAS_Dialog import _query_file_users
                users = _query_file_users(path, timeout=FILE_OWNER_PROBE_TIMEOUT)
            except Exception:
                log_exception('PYAS_Realtime.RealtimeMixin._file_owner_worker')
                users = []

            key = os.path.normcase(path)

            with self._file_owner_lock:
                entry = users[0] if users else (0, '')
                self._file_owner_cache[key] = (entry[0], entry[1], time.monotonic())
                self._file_owner_pending.discard(key)

    def _remember_file_owner(self, file_path):
        """事件刚到时问一次「谁占着它」,结果留给之后的弹窗用。"""
        try:
            self._file_owner_state()
            key = os.path.normcase(file_path)
            now = time.monotonic()

            with self._file_owner_lock:
                entry = self._file_owner_cache.get(key)

                if entry and now - entry[2] < FILE_OWNER_RECHECK_SECONDS:
                    return

                if key in self._file_owner_pending:
                    return

                if len(self._file_owner_pending) >= FILE_OWNER_QUEUE_LIMIT:
                    return

                self._file_owner_pending.add(key)

            try:
                self._file_owner_queue.put_nowait(file_path)
            except queue.Full:
                with self._file_owner_lock:
                    self._file_owner_pending.discard(key)
        except Exception:
            log_exception('PYAS_Realtime.RealtimeMixin._remember_file_owner')

    def _file_owner_for(self, file_path):
        """取事件时刻记下的发起方;过期或没记到就返回 None。"""
        try:
            cache = getattr(self, '_file_owner_cache', None)

            if not cache:
                return None

            with self._file_owner_lock:
                entry = cache.get(os.path.normcase(file_path))

            if not entry or not entry[0]:
                return None

            if time.monotonic() - entry[2] > FILE_OWNER_TTL_SECONDS:
                return None

            return (entry[0], entry[1])
        except Exception:
            log_exception('PYAS_Realtime.RealtimeMixin._file_owner_for')
            return None

    def _queue_file_scan(self, file_path, delay=FILE_SCAN_DEBOUNCE_SECONDS):
        self._schedule_file_task("scan", file_path, self.handle_new_file, delay)

    def _acquire_file_scan_gate(self, file_path):
        """Take a read handle that blocks writes but never blocks rename.

        只共享读会让下载器在收尾时失败:Edge/Chrome 先把内容写进 Temp 里的临时
        文件,下载完成再改名成正式文件名;扫描句柄不共享删除,改名就要 delete
        权限,于是报「另一程序正在使用此文件」(ERROR_SHARING_VIOLATION)。共享
        删除但**不放共享写**:内容在哈希期间不会被改写,重命名/删除仍可用。
        """
        ctypes.set_last_error(0)
        handle = self.kernel32.CreateFileW(
            file_path,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )

        if not handle or handle == INVALID_HANDLE_VALUE:
            return None, ctypes.get_last_error()

        return handle, 0

    def handle_new_file(self, file_path):
        try:
            with self.lock_config:
                if not self.pyas_config.get("document_switch", False):
                    return

            gate_handle, error = self._acquire_file_scan_gate(file_path)

            if not gate_handle:
                if error in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
                    self._queue_file_scan(file_path, FILE_SCAN_RETRY_SECONDS)

                return

            try:
                with self.lock_file_ops:
                    if file_path in self.virus_lock:
                        return

                result = self.safe_scan_engine(file_path)
                self.cloud_check(file_path)

                if result:
                    with self.lock_config:
                        interactive_mode = self.pyas_config.get("interactive_switch", False)

                    if interactive_mode:
                        self._lock_file(file_path, True, quiet=True)

                    if self.request_block_decision("File Block", source=file_path, detection=result):
                        quarantined = 0
                        try:
                            quarantined = self.manage_named_list(
                                "quarantine", [file_path], action="add", lock_func=self._lock_file
                            )
                        except Exception:
                            log_exception("PYAS_Realtime.handle_new_file.quarantine")

                        # 拦截必须留痕:隔离区条目已存在或锁定失败时 manage_named_list 返回 0,
                        # 若把写日志绑在它的返回值上,用户会看到弹窗却查不到任何记录。
                        self.write_log(
                            "BLOCK",
                            "File Block",
                            detail=None if quarantined >= 1 else self._loc(_LT["quarantine_no_new"]),
                            source=file_path,
                            file_hash=self.calc_file_hash(file_path),
                        )
                    else:
                        if interactive_mode:
                            self._lock_file(file_path, False, quiet=True)

                        self.write_log("INFO", "File Allow", source=file_path)
            finally:
                self.kernel32.CloseHandle(gate_handle)
        except Exception:
            log_exception("PYAS_Realtime.RealtimeMixin.handle_new_file:341")
            pass

    def protect_net_thread(self):
        with self.lock_net:
            self.exist_connections = set()

        while True:
            with self.lock_config:
                if not self.pyas_config.get("network_switch", False):
                    break

            try:
                time.sleep(0.5)
                conns = self.get_connections_list()

                with self.lock_net:
                    new_conns = conns - self.exist_connections
                    self.exist_connections = conns

                for key in new_conns:
                    observe_future(
                        self.protect_pool.submit(self.handle_new_connection, key),
                        "RealtimeMixin.handle_new_connection",
                    )

            except Exception as e:
                log_exception("PYAS_Realtime.RealtimeMixin.protect_net_thread:363")
                self.write_log("WARN", "protect_net_thread", detail=str(e), success=False)

        with self.lock_net:
            self.exist_connections = set()

    def handle_new_connection(self, key):
        pid, remote_addr, remote_port = key

        try:
            h = self.kernel32.OpenProcess(PYAS_PROCESS_NETWORK_ACCESS, False, pid)

            if not h:
                return

            try:
                remote_ip = f"{remote_addr & 0xFF}.{(remote_addr >> 8) & 0xFF}.{(remote_addr >> 16) & 0xFF}.{(remote_addr >> 24) & 0xFF}"
                file_path = self.norm_path(self.get_process_file(h))

                if (
                    file_path
                    and not self.is_in_whitelist(file_path)
                    and hasattr(self.heuristic, "network")
                    and remote_ip in self.heuristic.network
                ):
                    if self.request_block_decision(
                        "Network Block", source=file_path, target=f'{remote_ip}:{remote_port}', pid=pid, detection={'remote_ip': remote_ip}
                    ):
                        self._terminate_process_handle(h, pid=pid)
                        self.write_log(
                            "BLOCK",
                            "Network Block",
                            pid=pid,
                            source=file_path,
                            target=remote_ip,
                            file_hash=self.calc_file_hash(file_path),
                        )
                    else:
                        self.write_log(
                            "INFO", "Network Allow", pid=pid, source=file_path, target=remote_ip
                        )

            finally:
                self.kernel32.CloseHandle(h)

        except Exception as e:
            log_exception("PYAS_Realtime.RealtimeMixin.handle_new_connection:387")
            self.write_log("WARN", "handle_new_connection", pid=pid, detail=str(e), success=False)
