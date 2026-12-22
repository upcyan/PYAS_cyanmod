from PYAS_Diagnostics import log_exception
from PYAS_Diagnostics import observe_future, exception_sequence
from PYAS_ETW import ETW_LOG_TEXTS
import os
import fnmatch
import json
import time
import stat
import threading
from itertools import islice
import ctypes
import ctypes.wintypes
from PYAS_Tools import MEMORY_BASIC_INFORMATION
from PYAS_WinAPI import ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, FILE_SCAN_RETRY_SECONDS
from PYAS_Cloud import CloudQueueMixin
from PYAS_Behavior import MISS_PRUNE_ROUNDS
from PYAS_Detection import DetectionResult, detection_result

from PYAS_LogTexts import LOG_TEXTS as _LT


class ScannerMixin(CloudQueueMixin):
    def shadow_integrity_thread(self):
        """在册卷影被外部删除 = 勒索破坏回滚能力的前置动作,轮询告警。

        首轮延迟(等引擎与提权就绪);查询失败不误报,只在「确认消失」时告警。
        同一条缺失只告警一次(2026-11-04 实测:VSS 存储空间不足的自动回收会让
        同一条持续缺失数小时,5 分钟一刷共 260 条 —— 重复响铃只会被当噪音;
        集合恢复为空即台账对账完成后重置,新的缺失再报)。
        """
        import time as _time

        _time.sleep(300.0)
        notified = set()

        while True:
            try:
                result = self.verify_snapshots_intact()

                if result and result.get("missing"):
                    fresh = [item for item in result["missing"] if item not in notified]

                    if fresh:
                        notified.update(fresh)
                        self.write_log(
                            "WARN", "Behavior Snapshot",
                            detail=self._loc(_LT["shadow_integrity_violation"]).format(
                                ", ".join(fresh[:4])),
                            success=False,
                        )

                if result and result.get("pruned"):
                    # 消账:同一失账已告警到轮数上限,移出台账终止循环
                    notified.difference_update(result["pruned"])
                    self.write_log(
                        "INFO", "Behavior Snapshot",
                        detail=self._loc(_LT["shadow_ledger_reconciled"]).format(
                            MISS_PRUNE_ROUNDS, ", ".join(result["pruned"][:4])),
                    )
            except Exception:
                log_exception("PYAS_Scanner.ScannerMixin.shadow_integrity_thread")

            _time.sleep(300.0)

    def init_engine_thread(self):
        # 失败值先行绑定:try 之外的握手(engine_ready/onEngineReady)必须总能
        # 拿到本次初始化的真实结果,而不是在未授权首启上抛 UnboundLocalError
        ready = False
        try:
            self.start_daemon_thread(self.backup_mbr)
            self.start_daemon_thread(self.relock_file)
            self.start_daemon_thread(self.canary_housekeeping)
            self.start_daemon_thread(self.shadow_integrity_thread)
            self.init_whitelist()
            self.start_daemon_thread(self.popup_intercept_thread)

            def log_callback(x):
                self.write_log("INFO", "Load Engine", source=os.path.basename(x))

            self.heuristic.load_path(self.path_heuristic, callback=log_callback)
            self.properties.load_path(self.path_properties, callback=log_callback)
            # code 是前端 onEngineReady 的稳定锚点:detail 文案已本地化,
            # 按英文字符串匹配的旧约定在非英文界面永不命中(first_launch 卡 true)
            self.write_log(
                "INFO",
                "System",
                detail=self._loc(_LT["engine_ready"]),
                code="engine_ready",
            )

            if "-scan" in self.args_pyas:
                try:
                    idx = self.args_pyas.index("-scan")
                    self.trigger_context_scan(self.args_pyas[idx + 1])
                except Exception:
                    log_exception("PYAS_Scanner.ScannerMixin.init_engine_thread:31")
                    pass

            with self.lock_config:
                first_launch = self.pyas_config.get("first_launch", True)
                driver_enabled = self.pyas_config.get("driver_switch", False)
                context_enabled = self.pyas_config.get("context_switch", True)

            with self.lock_update:
                with self.lock_config:
                    context_enabled = self.pyas_config.get("context_switch", True)
                self.register_context_menu(context_enabled)

            with self.lock_update:
                with self.lock_config:
                    autostart_enabled = self.pyas_config.get("autostart_switch", True)

                if not self.manage_autostart(autostart_enabled) and autostart_enabled:
                    with self.lock_config:
                        self.pyas_config["autostart_switch"] = False
                        self.save_config()

                    self.ui_queue.put(
                        "(()=>{const ats=document.querySelector('[data-config-key=autostart_switch]');if(ats)ats.checked=false;})();"
                    )

            # first_launch 的落盘依赖前端 onEngineReady 回写;策略已经管理员
            # 授权初始化时不再被它拦住 —— 文案匹配回归曾让它永远卡 true,
            # 防护开关即使全开也不随启动拉起(2026-10-31 升级案例)
            policy_authorized = False
            policy_store = getattr(self, "_policy_store", None)

            if policy_store is not None and getattr(policy_store, "revision", None) is not None:
                policy_authorized = True

            if not first_launch or policy_authorized:
                with self.lock_config:
                    if self.pyas_config.get("process_switch"):
                        self.start_feature_thread(self.protect_proc_thread, "process_switch")

                    if self.pyas_config.get("document_switch"):
                        self.start_feature_thread(self.protect_file_thread, "document_switch")

                    if self.pyas_config.get("system_switch"):
                        self.start_feature_thread(self.protect_system_thread, "system_switch")

                    if self.pyas_config.get("network_switch"):
                        self.start_feature_thread(self.protect_net_thread, "network_switch")

                if driver_enabled:
                    if self.install_system_driver() and self.start_driver_listener(wait_ready=True):
                        pass
                    else:
                        self.stop_system_driver()

                        with self.lock_config:
                            self.pyas_config["driver_switch"] = False
                            self.save_config()

                        self.write_log(
                            "WARN",
                            "System",
                            detail=self._loc(_LT["driver_start_failed"]),
                            success=False,
                        )

                # ETW 溯源与驱动相互独立:驱动没开时它是唯一能追溯写入者的层。
                # 未提权/启动失败只记日志,不动用户开关 —— 提权重跑后应能直接生效。
                with self.lock_config:
                    etw_enabled = self.pyas_config.get("etw_attribution_switch", True)

                if etw_enabled and not self.start_etw_consumer():
                    self.write_log(
                        "WARN",
                        "ETW Attribution",
                        detail=self._loc(ETW_LOG_TEXTS["engine_init_skipped"]),
                        success=False,
                    )
                else:
                    # 消费流量自检:启动 10 秒后报一次各事件计数,溯源是否
                    # 真的在工作(parse_errors 应恒为 0)
                    self.log_etw_stats_once()
                    # 提权实例启动后补打快捷方式提权标记(有待办时)
                    self.start_daemon_thread(self._flag_shortcuts_if_pending)

                # 开关期望值与实际生效状态的启动核对:起不来的防护不在界面
                # 上冒充运行中(显示值纠正为实际,不回写策略文档)
                self.reconcile_switch_display()

            # 引擎本体就绪即算 ready,与上面 gate 是否启动防护线程无关:
            # 未授权首启本就预期不拉起防护线程。ready 曾只在 gate 内赋值,
            # 未授权首启走到下方握手时 UnboundLocalError 砸掉整个线程 ——
            # onEngineReady 永不推送,first_launch 永远卡 true,首启流程与
            # 策略向导、提权闭环全部失效(2026-12-22 安装案例)
            ready = True

        except Exception as e:
            log_exception("PYAS_Scanner.ScannerMixin.init_engine_thread:72")
            self.write_log("WARN", "init_engine_thread", detail=str(e), success=False)

        # 引擎就绪握手(上游):结果经 ui_queue 推给页面,首次启动流程据此推进
        with self.lock_config:
            self.engine_ready = ready
        if getattr(self, "_window", None):
            self.ui_queue.put(f"window.onEngineReady?.({json.dumps(ready)});")
        return ready

    def yield_files(self, targets):
        if isinstance(targets, str):
            if os.path.isdir(targets):
                for root, dirs, files in os.walk(targets):
                    dirs[:] = [d for d in dirs if not self._is_reparse_point(os.path.join(root, d))]

                    for f in files:
                        yield self.norm_path(os.path.join(root, f)), False

            elif os.path.isfile(targets):
                yield self.norm_path(targets), True

        elif isinstance(targets, (list, tuple, set)):
            for t in targets:
                yield from self.yield_files(t)

    def _is_reparse_point(self, path):
        try:
            if os.path.islink(path):
                return True

            if hasattr(os.path, "isjunction") and os.path.isjunction(path):
                return True

            st = os.lstat(path)
            return bool(getattr(st, "st_file_attributes", 0) & 0x400)
        except OSError:
            log_exception("PYAS_Scanner.ScannerMixin._is_reparse_point:101")
            return True

    AMSI_SCRIPT_EXTS = frozenset({
        ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".psm1",
        ".hta", ".bat", ".cmd",
    })

    def _amsi_scan(self, file_path):
        """AMSI 脚本内容扫描通道(独立/fail-open):命中返回判定,否则 None。"""
        try:
            if os.path.splitext(file_path)[1].lower() not in self.AMSI_SCRIPT_EXTS:
                return None

            from PYAS_Amsi import get_scanner

            outcome = get_scanner().scan_file(file_path)

            if outcome and outcome[0]:
                return detection_result(f"AMSI.Script.{outcome[1]}", "am")
        except Exception:
            log_exception("PYAS_Scanner.ScannerMixin._amsi_scan")

        return None
    def scan_engine(self, file_path):
        with self.lock_config:
            ext_switch = self.pyas_config.get("extension_switch", False)
            sen_switch = self.pyas_config.get("sensitive_switch", False)

        try:
            amsi_label = self._amsi_scan(file_path)

            if amsi_label:
                return amsi_label
        except Exception:
            log_exception("PYAS_Scanner.ScannerMixin.scan_engine:amsi")
            pass

        try:
            pe_label, pe_score = self.properties.pe_scan(file_path, enhanced_mode=sen_switch)

            if pe_label:
                return detection_result(pe_label, "ml", score=pe_score)
        except Exception:
            log_exception("PYAS_Scanner.ScannerMixin.scan_engine:115")
            pass

        try:
            if ext_switch:
                yara_label, _ = self.heuristic.yara_scan(file_path)

                if yara_label:
                    # 能力型启发规则(本 RuleScanner 只加载 Engine/Heuristic 集)
                    # 命中智能体家族目录树内的文件:降级为记录,不进待处理告警。
                    # 实测 2026-12-13:dsh-reverse-skill 的 bootstrap-reverse.ps1
                    # 与 onnxruntime-web 分发的压缩 bundle 撞
                    # TrojanDownloader_PS_StagedExecution —— 能力型规则对真实
                    # 引导脚本与兆级压缩 bundle 本就会成片误报。
                    # 防护真空边界:只降级启发规则这一个环节 —— 签名/ML/AMSI
                    # 照常拦截,树外命中照常弹窗,每次降级都留 WARN 审计;
                    # 勒索突发/诱饵/卷影/行为防御全部不受影响。
                    if (isinstance(yara_label, DetectionResult)
                            and self._path_in_agent_tree(file_path)):
                        self.write_log(
                            "WARN", "Agent Related Event",
                            source=file_path,
                            detail=self._loc(_LT["agent_tree_heuristic_downgraded"]).format(
                                str(yara_label)),
                            success=True,
                        )
                        return False
                    if isinstance(yara_label, DetectionResult):
                        # 浏览器扩展的解包/安装目录(Chrome/Edge 安装或更新 CRX 时的
                        # %TEMP%\scoped_dir*\CRX_INSTALL 与 User Data\*\Extensions):
                        # 压缩过的大 JS bundle 天然含 "WScrip"/"new Array"/"fromCharCode"
                        # 等碎片串,能力型启发规则在这类目录的误报率成片(实测 2026-12-16:
                        # Avast 扩展的 background.js 撞 Trojan_JS_FragmentedWSH)。
                        # 与智能体目录树同一边界:只降级启发规则这一环,签名/ML/AMSI
                        # 照常拦截,扩展目录之外照常弹窗,每次降级留 WARN 审计。
                        if not self._path_in_agent_tree(file_path) and self._path_in_browser_extension_dir(file_path):
                            self.write_log(
                                "WARN", "Agent Related Event",
                                source=file_path,
                                detail=self._loc(_LT["browser_extension_heuristic_downgraded"]).format(
                                    str(yara_label)),
                                success=True,
                            )
                            return False
                    if isinstance(yara_label, DetectionResult):
                        return yara_label
                    return detection_result(yara_label, "yr")
        except Exception:
            log_exception("PYAS_Scanner.ScannerMixin.scan_engine:123")
            pass

        return False

    @staticmethod
    def _path_in_agent_tree(path):
        """文件路径是否落在某个智能体家族目录树下。

        判定:路径任一段与 AGENT_CATALOG 该家族 paths 的尾段模式匹配
        (fnmatch,大小写不敏感;.workbuddy/WorkBuddy/.dsh/claude-* 等)。
        用于启发命中的降级判定 —— 目录名以家族段开头即视为家族自有树,
        匹配粒度到「段」,文件名参与匹配(避免把 user\\workbuddy-docs.txt
        这类散文件误认为树)。"""
        lowered = str(path or '').lower().replace('/', '\\')

        if not lowered:
            return False

        segments = lowered.split('\\')

        try:
            from PYAS_Agents import AGENT_CATALOG
        except Exception:
            return False

        for entry in AGENT_CATALOG:
            for pattern in entry.get('paths', ()):
                tail = str(pattern).replace('/', '\\').split('\\')[-1].lower()

                if not tail:
                    continue

                if any(fnmatch.fnmatch(segment, tail) for segment in segments):
                    return True

        return False

    # Chrome/Edge 在 User Data 下存放已安装扩展的浏览器产品目录名
    BROWSER_EXTENSION_PRODUCTS = (
        ("google", "chrome"),
        ("microsoft", "edge"),
    )

    @classmethod
    def _path_in_browser_extension_dir(cls, path):
        """文件路径是否落在浏览器扩展的解包/安装目录内。

        两类位置(大小写不敏感,按路径段匹配,不依赖文件名):
        1. 安装/更新 CRX 时的临时解包目录:...\\Temp\\scoped_dir*\\CRX_INSTALL\\...
        2. 已安装扩展目录:...\\{Google\\Chrome|Microsoft\\Edge}\\User Data\\<profile>\\Extensions\\...

        只用于"能力型启发规则命中降级为记录"这一环节,与智能体家族目录树
        同一防护边界:签名/ML/AMSI 与目录之外的命中都不受影响。"""
        lowered = str(path or '').strip().lower().replace('/', '\\')

        if not lowered:
            return False

        segments = [segment for segment in lowered.split('\\') if segment]

        if len(segments) < 2:
            return False

        # 1) CRX_INSTALL 临时解包目录:scoped_dir* 的下一段必须是 crx_install
        for index in range(len(segments) - 1):
            if fnmatch.fnmatch(segments[index], 'scoped_dir*') and segments[index + 1] == 'crx_install':
                return True

        # 2) 已安装扩展:...\<product>\user data\<profile>\extensions\...
        for index, segment in enumerate(segments):
            if segment != 'user data' or index + 2 >= len(segments):
                continue

            if segments[index + 2] != 'extensions':
                continue

            prefix = segments[:index]

            if any(
                prefix[pos] == product[0] and prefix[pos + 1] == product[1]
                for pos in range(len(prefix) - 1)
                for product in cls.BROWSER_EXTENSION_PRODUCTS
            ):
                return True

        return False

    # 1920=ERROR_FILE_INVALID(0字节/重解析点等本质不可读,如 WindowsApps 应用执行别名)
    # 2=ERROR_FILE_NOT_FOUND:这两类重试永远不会成功,直接放弃
    PERMANENT_SCAN_ERRORS = frozenset({2, 1920})
    DEFER_LOG_INTERVAL = 30.0
    MAX_SCAN_RETRIES = 3

    def _scan_retry_state(self):
        if not hasattr(self, "_scan_retry_counts"):
            self._scan_retry_counts = {}
            self._defer_log_at = {}

        return self._scan_retry_counts, self._defer_log_at

    def _defer_log_throttled(self, norm_path, error):
        """同一文件的 Scan Deferred 日志 30 秒限频,防止任何原因的刷屏。"""
        _, log_at = self._scan_retry_state()
        now = time.monotonic()
        last = log_at.get(norm_path, -1e9)

        if now - last < self.DEFER_LOG_INTERVAL:
            return

        log_at[norm_path] = now
        self.write_log(
            "WARN", "Scan Deferred",
            source=norm_path, code=error, success=False,
            detail=self._loc(_LT["scan_deferred"]).format(error),
        )

    def safe_scan_engine(self, file_path, *, retry_attempt=0):
        norm_path = self.norm_path(file_path)

        if not norm_path:
            return False

        gate, error = self._acquire_file_scan_gate(norm_path)

        if not gate:
            counts, _ = self._scan_retry_state()
            self._defer_log_throttled(norm_path, error)

            # 永久错误或重试次数用尽:放弃排 verify(切断 0.5s 无限自旋)
            if error in self.PERMANENT_SCAN_ERRORS or counts.get(norm_path, 0) >= self.MAX_SCAN_RETRIES:
                counts.pop(norm_path, None)
                return self.scan_engine(norm_path)

            counts[norm_path] = counts.get(norm_path, 0) + 1
            self._schedule_file_task("verify", norm_path, self._retry_verified_scan, 0.5)
            return self.scan_engine(norm_path)

        # 成功拿到 gate:清空该文件的历史重试计数
        self._scan_retry_state()[0].pop(norm_path, None)

        try:
            file_hash = self.calc_file_hash(norm_path)

            if not file_hash:
                return self.scan_engine(norm_path)

            with self.lock_config:
                policy = (
                    bool(self.pyas_config.get("extension_switch", False)),
                    bool(self.pyas_config.get("sensitive_switch", False)),
                )

            cache_key = (file_hash, policy)

            with self.lock_file_ops:
                if cache_key in self.hash_cache:
                    return self.hash_cache[cache_key]

                event = self.scan_events.get(cache_key)
                needs_scan = event is None

                if needs_scan:
                    event = threading.Event()
                    self.scan_events[cache_key] = event

            if not needs_scan:
                event.wait(timeout=60)

                with self.lock_file_ops:
                    if cache_key in self.hash_cache:
                        return self.hash_cache[cache_key]

                return self.scan_engine(norm_path)

            try:
                before_exceptions = exception_sequence()
                result = self.scan_engine(norm_path)
                scan_succeeded = exception_sequence() == before_exceptions

                with self.lock_config:
                    current_policy = (
                        bool(self.pyas_config.get("extension_switch", False)),
                        bool(self.pyas_config.get("sensitive_switch", False)),
                    )

                if scan_succeeded and current_policy == policy:
                    with self.lock_file_ops:
                        if len(self.hash_cache) >= 100000:
                            for key in list(islice(self.hash_cache, 10000)):
                                del self.hash_cache[key]

                        self.hash_cache[cache_key] = result

                return result
            finally:
                with self.lock_file_ops:
                    self.scan_events.pop(cache_key, None)
                    event.set()
        finally:
            self.kernel32.CloseHandle(gate)

    def _retry_verified_scan(self, file_path, retry_attempt):
        if self.closing or not os.path.isfile(file_path):
            return

        result = self.safe_scan_engine(file_path, retry_attempt=retry_attempt)

        if result:
            if self.request_block_decision("Deferred Scan Block", source=file_path, detection=result):
                try:
                    self.manage_named_list(
                        "quarantine", [file_path], action="add", lock_func=self._lock_file
                    )
                except Exception:
                    log_exception("PYAS_Scanner._retry_verified_scan.quarantine")

                # 与 File Block 同规:隔离区写入失败也必须留痕
                self.write_log(
                    "BLOCK",
                    "Deferred Scan Block",
                    source=file_path,
                    file_hash=self.calc_file_hash(file_path),
                )
            else:
                self.write_log("INFO", "Deferred Scan Allow", source=file_path)

    def _scan_result_messages(self, count=None, scanned=None, elapsed=None):
        if count is None or scanned is None or elapsed is None:
            with self.lock_virus:
                count = len(getattr(self, "virus_results", [])) if count is None else count
                scanned = getattr(self, "scan_count", 0) if scanned is None else scanned
                scan_start = getattr(self, "scan_start", time.time())
                elapsed = int(time.time() - scan_start) if elapsed is None else elapsed

        return {
            "traditional_switch": f"發現 {count} 個病毒，掃描 {scanned} 個檔案，耗時 {elapsed} 秒",
            "simplified_switch": f"发现 {count} 个病毒，扫描 {scanned} 个文件，耗时 {elapsed} 秒",
            "english_switch": f"Found {count} viruses, scanned {scanned} files, time {elapsed}s",
            "japanese_switch": f"{count} 個のウイルスを発見し、{scanned} 個のファイルをスキャンしました（所要時間 {elapsed} 秒）",
            "korean_switch": f"바이러스 {count}개 발견, 파일 {scanned}개 검사, 소요 시간 {elapsed}초",
            "french_switch": f"{count} virus trouvés, {scanned} fichiers analysés, temps {elapsed}s",
            "spanish_switch": f"Se encontraron {count} virus, {scanned} archivos escaneados, tiempo {elapsed}s",
            "hindi_switch": f"{count} वायरस मिले, {scanned} फ़ाइलें स्कैन की गईं, समय {elapsed}s",
            "arabic_switch": f"تم العثور على {count} فيروسات، تم فحص {scanned} ملفات، الوقت {elapsed} ثانية",
            "russian_switch": f"Найдено {count} вирусов, проверено {scanned} файлов, время {elapsed}с",
            "slovenian_switch": f"Najdenih {count} virusov, skeniranih {scanned} datotek, čas {elapsed}s",
            "german_switch": f"{count} Viren gefunden, {scanned} Dateien gescannt, Dauer {elapsed}s",
        }

    def _is_scan_cancel_requested(self):
        with self.lock_virus:
            return getattr(self, "scan_stop_requested", False)

    def _finish_scan_cancelled(self, messages=None):
        with self.lock_virus:
            count = len(getattr(self, "virus_results", []))
            scanned = getattr(self, "scan_count", 0)
            scan_start = getattr(self, "scan_start", time.time())
            elapsed = int(time.time() - scan_start)
            self.scan_running = False
            self.scan_preparing = False
            self.scan_finished = True
            self.scan_stop_requested = False

        messages = messages or self._scan_result_messages(count, scanned, elapsed)

        if self._window:
            js_cmd = f"if(window.finishScan) window.finishScan({json.dumps(messages)}, {count});"
            self.ui_queue.put(js_cmd)

        return False

    def _begin_scan_preparation(self):
        with self.lock_virus:
            if getattr(self, "scan_running", False) or getattr(self, "scan_preparing", False):
                return False

            self.scan_preparing = True
            self.scan_stop_requested = False
            self.scan_finished = False
            self.virus_results = []
            self.scan_count = 0
            self.scan_start = time.time()
            return True

    def start_scan(self, targets, from_preparing=False):
        with self.lock_virus:
            if getattr(self, "scan_running", False) or (
                getattr(self, "scan_preparing", False) and not from_preparing
            ):
                return False

            if getattr(self, "scan_stop_requested", False):
                self.scan_running = False
                self.scan_preparing = False
                self.scan_finished = True
                return False

            self.scan_preparing = False
            self.scan_running = True
            self.scan_finished = False
            self.scan_stop_requested = False
            self.virus_results = []
            self.scan_count = 0
            self.scan_start = time.time()

        try:
            observe_future(
                self.scan_pool.submit(self.scan_worker, targets), "ScannerMixin.scan_worker"
            )
            return True
        except Exception:
            log_exception("PYAS_Scanner.ScannerMixin.start_scan:253")

            with self.lock_virus:
                self.scan_running = False
                self.scan_preparing = False
                self.scan_finished = True

            return False

    def scan_worker(self, targets):
        last_update = 0.0

        try:
            for file_path, is_explicit in self.yield_files(targets):
                with self.lock_virus:
                    if not self.scan_running or getattr(self, "scan_stop_requested", False):
                        break

                norm_path = self.norm_path(file_path)

                if not norm_path:
                    continue

                current_time = time.time()

                if current_time - last_update >= 0.05:
                    if self._window:
                        js_cmd = f"if(window.updateScanProgress) window.updateScanProgress({json.dumps(norm_path.replace(os.sep, '/'))});"
                        self.ui_queue.put(js_cmd)

                    last_update = current_time

                was_locked = False

                try:
                    with self.lock_file_ops:
                        if norm_path in self.virus_lock:
                            self._lock_file(norm_path, False)
                            was_locked = True

                    if self.is_in_whitelist(norm_path):
                        continue

                    with self.lock_virus:
                        if not self.scan_running or getattr(self, "scan_stop_requested", False):
                            break

                        self.scan_count += 1

                    with self.lock_config:
                        ext_filter = self.pyas_config.get("suffix_switch", True)
                        suffix = self.pyas_config.get("suffix", [])

                    if (
                        not is_explicit
                        and ext_filter
                        and os.path.splitext(norm_path)[-1].lower() not in suffix
                    ):
                        continue

                    result = self.safe_scan_engine(norm_path)

                    with self.lock_virus:
                        if not self.scan_running or getattr(self, "scan_stop_requested", False):
                            break

                    if result:
                        with self.lock_virus:
                            self.virus_results.append(norm_path)

                        if self._window:
                            js_cmd = f"if(window.addVirusResult) window.addVirusResult({json.dumps(result)}, {json.dumps(norm_path.replace(os.sep, '/'))});"
                            self.ui_queue.put(js_cmd)

                        self.write_log(
                            "SCAN",
                            "Virus Detected",
                            source=norm_path,
                            file_hash=self.calc_file_hash(norm_path),
                        )

                    self.cloud_check(norm_path)
                except Exception as e:
                    log_exception("PYAS_Scanner.ScannerMixin.scan_worker:318")
                    self.write_log(
                        "WARN", "Scan Engine", source=norm_path, detail=str(e), success=False
                    )

                finally:
                    if was_locked:
                        self._lock_file(norm_path, True)

        finally:
            with self.lock_virus:
                cancelled = getattr(self, "scan_stop_requested", False)
                self.scan_running = False
                self.scan_preparing = False
                self.scan_finished = True
                self.scan_stop_requested = False
                count, scanned, elapsed = (
                    len(self.virus_results),
                    self.scan_count,
                    int(time.time() - self.scan_start),
                )

            messages = self._scan_result_messages(count, scanned, elapsed)
            log_detail = f"Found {count} viruses, scanned {scanned} files, time {elapsed}s"

            if self._window:
                js_cmd = (
                    f"if(window.finishScan) window.finishScan({json.dumps(messages)}, {count});"
                )
                self.ui_queue.put(js_cmd)

            self.write_log("INFO", "Scan Summary", detail=log_detail)

    def stop_scan(self):
        with self.lock_virus:
            active = getattr(self, "scan_running", False) or getattr(self, "scan_preparing", False)

            if active:
                self.scan_stop_requested = True
                self.scan_running = False

            return active

    def trigger_scan(self, method):
        targets = []

        if not self._begin_scan_preparation():
            return False

        try:
            if method == "smart":
                for folder in ["Desktop", "Downloads", "AppData"]:
                    if self._is_scan_cancel_requested():
                        return self._finish_scan_cancelled()

                    fp = os.path.join(self.path_user, folder)

                    if os.path.exists(fp):
                        targets.append(fp)

                if self._is_scan_cancel_requested():
                    return self._finish_scan_cancelled()

                if os.path.exists(self.path_config):
                    targets.append(self.path_config)

                buf = ctypes.create_unicode_buffer(1024)
                max_address = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF
                system_dir = self.path_system.lower()

                for proc in self.get_process_list():
                    if self._is_scan_cancel_requested():
                        return self._finish_scan_cancelled()

                    if proc["path"] and proc["path"] != "None":
                        targets.append(proc["path"])

                    pid = proc["pid"]

                    if pid <= 4:
                        continue

                    h_process = self.kernel32.OpenProcess(0x1000, False, pid)

                    if h_process:
                        try:
                            address = 0
                            mbi = MEMORY_BASIC_INFORMATION()

                            while (
                                address < max_address
                                and not self._is_scan_cancel_requested()
                                and self.kernel32.VirtualQueryEx(
                                    h_process,
                                    ctypes.c_void_p(address),
                                    ctypes.byref(mbi),
                                    ctypes.sizeof(mbi),
                                )
                            ):

                                if mbi.State == 0x1000 and mbi.Type == 0x1000000:
                                    if self.psapi.GetMappedFileNameW(
                                        h_process, ctypes.c_void_p(address), buf, 1024
                                    ):
                                        raw_path = buf.value

                                        if raw_path.startswith("\\"):
                                            raw_path = self.device_path_to_drive(raw_path)

                                        file_path = self.norm_path(raw_path)

                                        if file_path and not file_path.lower().startswith(
                                            system_dir
                                        ):
                                            targets.append(file_path)

                                if mbi.RegionSize == 0:
                                    break

                                address += mbi.RegionSize
                        finally:
                            self.kernel32.CloseHandle(h_process)

                    if self._is_scan_cancel_requested():
                        return self._finish_scan_cancelled()

                if not self.start_scan(list(set(targets)), from_preparing=True):
                    return self._finish_scan_cancelled()

                return True

            elif method == "file":
                targets = self.select_files()

                if self._is_scan_cancel_requested():
                    return self._finish_scan_cancelled()

                if targets:
                    if not self.start_scan(targets, from_preparing=True):
                        return self._finish_scan_cancelled()

                    return True

                return self._finish_scan_cancelled()

            elif method == "path":
                targets = self.select_folder()

                if self._is_scan_cancel_requested():
                    return self._finish_scan_cancelled()

                if targets:
                    if not self.start_scan(targets, from_preparing=True):
                        return self._finish_scan_cancelled()

                    return True

                return self._finish_scan_cancelled()

            elif method == "full":
                targets = [f"{chr(d)}:/" for d in range(65, 91) if os.path.exists(f"{chr(d)}:/")]

                if self._is_scan_cancel_requested() or not self.start_scan(
                    targets, from_preparing=True
                ):
                    return self._finish_scan_cancelled()

                return True

            return self._finish_scan_cancelled()

        except Exception as e:
            log_exception("PYAS_Scanner.ScannerMixin.trigger_scan:453")
            self.write_log("WARN", "trigger_scan", detail=str(e), success=False)
            return self._finish_scan_cancelled()

    def _queue_virus_delete(self, file_path):
        self._schedule_file_task("delete", file_path, self._retry_virus_delete, 0.5)

    def _retry_virus_delete(self, file_path):
        file_hash = self.calc_file_hash(file_path)

        try:
            with self.lock_file_ops:
                if file_path in self.virus_lock:
                    self._lock_file(file_path, False)

            target_key = os.path.normcase(self.norm_path(file_path, must_exist=False) or file_path)

            for proc in self.get_process_list():
                proc_path = proc.get("path")

                if not proc_path or proc_path == "None":
                    continue

                proc_key = os.path.normcase(
                    self.norm_path(proc_path, must_exist=False) or proc_path
                )

                if proc_key == target_key:
                    self._kill_process(
                        proc["pid"], expected_path=file_path, created=proc.get("created")
                    )

            try:
                os.chmod(file_path, stat.S_IWRITE)
            except Exception:
                log_exception("PYAS_Scanner.ScannerMixin._retry_virus_delete:480")
                pass

            os.remove(file_path)

        except FileNotFoundError:
            pass
        except Exception as e:
            log_exception("PYAS_Scanner.ScannerMixin._retry_virus_delete:486")
            self._lock_file(file_path, True, quiet=True)
            self._queue_virus_delete(file_path)
            self.write_log("INFO", "Virus Delete Deferred", source=file_path, detail=str(e))
            return

        self.remove_list_items("quarantine", [file_path])

        with self.lock_virus:
            target_key = os.path.normcase(self.norm_path(file_path, must_exist=False) or file_path)
            self.virus_results = [
                result
                for result in self.virus_results
                if os.path.normcase(self.norm_path(result, must_exist=False) or result)
                != target_key
            ]

        self.write_log(
            "INFO",
            "Virus Delete",
            source=file_path,
            file_hash=file_hash,
            operate=True,
            success=True,
        )

    def solve_scan(self, file_paths):
        if not isinstance(file_paths, (list, tuple)) or not file_paths:
            return []

        deleted_paths = []
        proc_map = {}

        for proc in self.get_process_list():
            if proc["path"] and proc["path"] != "None":

                norm_p = self.norm_path(proc["path"], must_exist=False)

                if norm_p:
                    proc_map.setdefault(os.path.normcase(norm_p), []).append(proc["pid"])

        last_update = 0.0

        with self.lock_virus:
            deleted_set = set()
            result_paths = {os.path.normcase(path): path for path in self.virus_results}
            handled = set()

            for raw_path in file_paths:
                if not isinstance(raw_path, str) or not raw_path or "\0" in raw_path:
                    continue
                normalized = self.norm_path(raw_path, must_exist=False)
                if not normalized:
                    continue
                path_key = os.path.normcase(normalized)
                path = result_paths.get(path_key)
                if path is None or path_key in handled:
                    continue
                handled.add(path_key)

                current_time = time.time()

                if current_time - last_update >= 0.05:
                    if self._window:
                        self.ui_queue.put(
                            f"if(window.updateDeleteProgress) window.updateDeleteProgress({json.dumps(path.replace(os.sep, '/'))});"
                        )

                    last_update = current_time

                try:
                    if path in self.virus_lock:
                        self._lock_file(path, False)

                    if path_key in proc_map:
                        for pid in proc_map[path_key]:
                            self._kill_process(pid, expected_path=path)

                    try:
                        os.chmod(path, stat.S_IWRITE)
                    except Exception:
                        log_exception("PYAS_Scanner.ScannerMixin.solve_scan:538")
                        pass

                    file_hash = self.calc_file_hash(path)

                    try:
                        os.remove(path)
                    except Exception as e:
                        log_exception("PYAS_Scanner.ScannerMixin.solve_scan:544")
                        self._lock_file(path, True, quiet=True)
                        self._queue_virus_delete(path)
                        self.write_log("INFO", "Virus Delete Deferred", source=path, detail=str(e))
                        continue

                    self.remove_list_items("quarantine", [path])
                    deleted_paths.append(raw_path)
                    deleted_set.add(path)
                    self.write_log(
                        "INFO",
                        "Virus Delete",
                        source=path,
                        file_hash=file_hash,
                        operate=True,
                        success=True,
                    )

                except Exception as e:
                    log_exception("PYAS_Scanner.ScannerMixin.solve_scan:555")
                    self._lock_file(path, True)
                    self.write_log(
                        "SCAN",
                        "Virus Delete",
                        source=path,
                        file_hash=self.calc_file_hash(path),
                        detail=str(e),
                        operate=True,
                        success=False,
                    )

            if deleted_set:
                self.virus_results = [p for p in self.virus_results if p not in deleted_set]

            remaining = len(self.virus_results)

        messages = {
            "traditional_switch": f"剩餘 {remaining} 個病毒，已刪除 {len(deleted_paths)} 個檔案。",
            "simplified_switch": f"剩余 {remaining} 个病毒，已删除 {len(deleted_paths)} 个文件。",
            "english_switch": f"Remaining {remaining} viruses, deleted {len(deleted_paths)} files.",
            "japanese_switch": f"残りのウイルス {remaining} 個、削除されたファイル {len(deleted_paths)} 個。",
            "korean_switch": f"남은 바이러스 {remaining}개, 삭제된 파일 {len(deleted_paths)}개.",
            "french_switch": f"Virus restants : {remaining}, fichiers supprimés : {len(deleted_paths)}.",
            "spanish_switch": f"Virus restantes: {remaining}, archivos eliminados: {len(deleted_paths)}.",
            "hindi_switch": f"शेष वायरस {remaining}, हटाए गए फ़ाइलें {len(deleted_paths)}.",
            "arabic_switch": f"الفيروسات المتبقية {remaining}، تم حذف {len(deleted_paths)} ملفات.",
            "russian_switch": f"Осталось вирусов: {remaining}, удалено файлов: {len(deleted_paths)}.",
            "slovenian_switch": f"Preostalih virusov: {remaining}, izbrisanih datotek: {len(deleted_paths)}.",
            "german_switch": f"Verbleibende Viren: {remaining}, gelöschte Dateien: {len(deleted_paths)}.",
        }

        if self._window:
            self.ui_queue.put(
                f"if(window.finishScan) window.finishScan({json.dumps(messages)}, {remaining});"
            )

        return deleted_paths

    def remove_virus_result(self, paths):
        with self.lock_virus:
            norm_paths = set(self.norm_path(p, must_exist=False) for p in paths)
            self.virus_results = [p for p in self.virus_results if p not in norm_paths]
            return len(self.virus_results)
