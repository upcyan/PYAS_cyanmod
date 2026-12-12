from PYAS_Diagnostics import log_exception
from PYAS_AI import mask_ai_key
from PYAS_ETW import ETW_LOG_TEXTS, is_elevated
from PYAS_Version import UPSTREAM_TRACKED
import os
import copy
import json
import threading
from PYAS_Storage import atomic_write_json
from PYAS_WindowsPaths import machine_state_path


STARTUP_LANGUAGES = frozenset((
    "traditional_switch", "simplified_switch", "english_switch",
    "japanese_switch", "korean_switch", "french_switch", "spanish_switch",
    "hindi_switch", "arabic_switch", "russian_switch", "slovenian_switch",
    "german_switch",
))


class ConfigMixin:
    def _loc(self, text_dict):
        with self.lock_config:
            lang = (
                self.pyas_config.get("language", "traditional_switch")
                if hasattr(self, "pyas_config")
                else "traditional_switch"
            )

        return text_dict.get(lang, text_dict.get("traditional_switch", ""))

    # 主语言 ID(LANGID 低 10 位)到界面语言选项的映射
    SYSTEM_UI_LANGUAGES = {
        0x0001: "arabic_switch",
        0x000A: "spanish_switch",
        0x000C: "french_switch",
        0x0011: "japanese_switch",
        0x0012: "korean_switch",
        0x0019: "russian_switch",
        0x0024: "slovenian_switch",
        0x0039: "hindi_switch",
    }

    def detect_system_language(self):
        """首次生成配置时没有用户偏好,按用户 UI 语言选择界面语言;
        中文细分简繁,非 Windows 或检测失败时回退英文。"""
        try:
            import ctypes

            windll = getattr(ctypes, "windll", None)

            if windll is None:
                return "english_switch"

            langid = int(windll.kernel32.GetUserDefaultUILanguage()) & 0xFFFF
        except Exception:
            return "english_switch"

        if (langid & 0x03FF) == 0x0004:
            return "simplified_switch" if langid in (0x0804, 0x1004) else "traditional_switch"

        return self.SYSTEM_UI_LANGUAGES.get(langid & 0x03FF, "english_switch")
    def _config_storage_path(self):
        if getattr(self, "_validate_machine_config", False):
            return machine_state_path("Config.json")
        return self.file_config

    def load_config(self):
        if getattr(self, '_policy_required', False):
            self._load_scoped_config()
            return
        with self.lock_config:
            try:
                path = self._config_storage_path()
            except OSError as error:
                self.pyas_config = copy.deepcopy(self.pyas_default)
                log_exception("PYAS_Config.ConfigMixin.load_config")
                self.write_log("WARN", "load_config", detail=str(error), success=False)
                return

            if not os.path.exists(path):
                self.pyas_config = copy.deepcopy(self.pyas_default)
                args = getattr(self, "args_pyas", ())
                for flag, language in zip(args, args[1:]):
                    if flag == "-lang" and language in STARTUP_LANGUAGES:
                        self.pyas_config["language"] = language
                        break

                self.write_log("INFO", "Config Update", detail="Create default config")
                self.save_config()

            else:
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        self.pyas_config = copy.deepcopy(self.pyas_default)
                        self.pyas_config.update(data)

                    self.pyas_config["version"] = self.pyas_default["version"]
                    whitelist_metadata_updated = False

                    for item in self.pyas_config.get("white_list", []):
                        if not isinstance(item, dict) or not item.get("file") or "is_dir" in item:
                            continue

                        item_path = self.norm_path(item["file"], must_exist=False)

                        if item_path and os.path.exists(item_path):
                            item["is_dir"] = os.path.isdir(item_path)
                            whitelist_metadata_updated = True

                    # 启动时回填 is_dir 属于派生信息,不是管理员的授权变更。
                    # 受策略约束时不能偷偷落盘(那是没有租约的策略写入,会被拒绝),
                    # 每次启动重新算一遍即可,代价是几次 stat。
                    if whitelist_metadata_updated and not getattr(self, '_policy_required', False):
                        self.save_config()
                except Exception as e:
                    log_exception("PYAS_Config.ConfigMixin.load_config:40")
                    self.pyas_config = copy.deepcopy(self.pyas_default)
                    self.pyas_config["language"] = self.detect_system_language()
                    self.write_log("WARN", "load_config", detail=str(e), success=False)

    def save_config(self):
        if getattr(self, '_policy_required', False):
            store = getattr(self, '_policy_store', None)
            if store is None:
                return False
            with self.lock_config:
                snapshot = copy.deepcopy(self.pyas_config)
            return store.save(snapshot)
        with self.lock_config:
            try:
                config = self.pyas_config
                pending = getattr(self, "_pending_config_update", None)

                if pending is not None:
                    key, existed, previous_value = pending
                    config = config.copy()

                    if existed:
                        config[key] = previous_value
                    else:
                        config.pop(key, None)

                atomic_write_json(self._config_storage_path(), config)
                return True
            except Exception as error:
                log_exception("PYAS_Config.ConfigMixin.save_config:49")
                self.write_log("WARN", "save_config", detail=str(error), success=False)
                return False

    def update_config(self, key, value):
        # 只接受 schema 里的键与匹配的类型。上游 3.7.6 用一张硬编码白名单加固写入口,
        # 但本分支多出来的键(ai_*/行为防御/进程溯源/交互式/智能体,以及用户偏好)
        # 不在那张表里;合并后这些开关会被静默拒绝,界面上就是「点了没反应」。
        from PYAS_Policy import BOOL_KEYS, NUMBER_KEYS, STRING_KEYS

        bool_keys = BOOL_KEYS | {'first_launch', 'dnd_switch', 'driver_alert_exempt',
                                 'driver_home_hidden'}
        string_keys = STRING_KEYS | {'language', 'theme', 'notify_channel'}

        if key in bool_keys:
            if not isinstance(value, bool):
                return None
        elif key in NUMBER_KEYS:
            if isinstance(value, bool) or not isinstance(value, int):
                return None
        elif key in string_keys:
            if not isinstance(value, str):
                return None
        else:
            return None

        with self.lock_update:
            with self.lock_config:
                old_value = self.pyas_config.get(key)

                if old_value == value:
                    # 上游 3.7.6:首启复核未完成时重开自启动/右键菜单,按已存意图立即补执行
                    verify_first_launch = value is True and self.pyas_config.get("first_launch", False)

                    if verify_first_launch and key == "autostart_switch":
                        verified = self.autostart_mode == "task" or self.manage_autostart(True)
                        return True if verified else None

                    if verify_first_launch and key == "context_switch":
                        return True if self.register_context_menu(True) else None

                    return value

                defer_driver_disable = key == "driver_switch" and not value
                pending = (key, key in self.pyas_config, old_value)
                self._pending_config_update = pending

                if not defer_driver_disable:
                    self.pyas_config[key] = value
                # Fork AI authority changes invalidate all old model generations,
                # even when the user quickly disables and re-enables the setting.
                if key in ('ai_assist_switch', 'ai_auto_execute'):
                    from PYAS_AI import clear_verdict_cache
                    self._ai_config_epoch = getattr(self, '_ai_config_epoch', 0) + 1
                    clear_verdict_cache()

            def apply_switch(state):
                if key == "cloud_switch":
                    with self.lock_config:
                        if state:
                            self.cloud_cancel_event = threading.Event()
                        else:
                            self.cloud_cancel_event.set()
                elif (
                    key in ("process_switch", "document_switch", "system_switch", "network_switch")
                    and state
                ):
                    target = {
                        "process_switch": self.protect_proc_thread,
                        "document_switch": self.protect_file_thread,
                        "system_switch": self.protect_system_thread,
                        "network_switch": self.protect_net_thread,
                    }[key]
                    self.start_feature_thread(target, key)
                elif key == "driver_switch":
                    if state:
                        if self.install_system_driver() and self.start_driver_listener(
                            wait_ready=True
                        ):
                            return True

                        self.stop_system_driver()
                        return False

                    return bool(self.stop_system_driver())
                elif key == "etw_attribution_switch":
                    if state:
                        if not is_elevated():
                            # 未提权:本进程建不了 ETW 会话。值随正常路径持久化,
                            # 策略 helper 提交后以管理员重启本应用(一次 UAC),
                            # 重启后引擎初始化自动接管。若提权重启未发生(提交
                            # 失败),update_config 会回滚此值,不会出现假开
                            return True

                        return bool(self.start_etw_consumer())

                    return self._stop_etw_with_behavior_notice()
                elif key == "behavior_defense_switch":
                    if state:
                        if not is_elevated():
                            # 同上:非提权时值持久化,重启后引擎初始化接管
                            return True

                        if not self.start_etw_consumer():
                            from PYAS_Behavior import ACTION_DEFENSE, BEHAVIOR_LOG_TEXTS

                            self.write_log(
                                "WARN",
                                ACTION_DEFENSE,
                                detail=self._loc(BEHAVIOR_LOG_TEXTS["requires_etw"]),
                                success=False,
                            )
                            return False

                        return True

                    return True
                elif key == "context_switch":
                    return self.register_context_menu(state, retry=bool(state)) is not False
                elif key == "classic_menu_switch":
                    return self.manage_classic_context_menu(state)
                elif key == "autostart_switch":
                    # 仅设置页开关允许弹 UAC 申请提权自启动;开机复核走默认不弹窗
                    return bool(self.manage_autostart(state, allow_elevate=True))
                elif key == "document_switch" and not state:
                    self._cancel_pending_file_scans()
                    # 先 CancelIoEx 再关句柄:同步读挂起期间直接 CloseHandle 会
                    # 让监视线程永久卡死(句柄失效后事件静默丢失)
                    self.stop_dir_watcher()
                elif key == "suspend_switch" and not state:
                    with self.lock_proc:
                        for handle in list(getattr(self, "suspended_procs", ())):
                            if self.ntdll.NtResumeProcess(handle) != 0:
                                raise OSError("Could not resume suspended process")

                            self.suspended_procs.discard(handle)

                return True

            action_succeeded = False

            try:
                if key in ("extension_switch", "sensitive_switch"):
                    with self.lock_file_ops:
                        self.hash_cache.clear()

                action_succeeded = apply_switch(value)

                if not action_succeeded:
                    raise RuntimeError(f"Could not apply {key}")

                with self.lock_config:
                    self.pyas_config[key] = value
                    self._pending_config_update = None

                    if self.save_config() is False:
                        self._pending_config_update = pending
                        raise OSError("Could not persist configuration")

                self.write_log("INFO", "Config Update", detail=f"[{key}] {old_value} -> {value}")

                if key == "language" and self.tray_icon:
                    try:
                        self.tray_icon.update_menu()
                    except Exception:
                        log_exception("PYAS_Config.ConfigMixin.update_config:116")
                        pass

                return value
            except Exception as error:
                log_exception("PYAS_Config.ConfigMixin.update_config:119")
                self.write_log("WARN", "Config Update", detail=f"[{key}] {error}", success=False)

                with self.lock_config:
                    self.pyas_config[key] = old_value

                if action_succeeded:
                    try:
                        if apply_switch(old_value) is False:
                            raise RuntimeError(f"Could not roll back {key}")
                    except Exception as rollback_error:
                        log_exception("PYAS_Config.ConfigMixin.update_config:127")
                        self.write_log(
                            "WARN",
                            "Config Rollback",
                            detail=f"[{key}] {rollback_error}",
                            success=False,
                        )

                        if key == "driver_switch":
                            with self.lock_config:
                                self.pyas_config[key] = bool(self.check_system_driver())

                try:
                    self.evaluate_js_safe(
                        f"if(window.revertSwitch) window.revertSwitch({json.dumps(key)});"
                    )
                except Exception:
                    log_exception("PYAS_Config.ConfigMixin.update_config:135")
                    pass

                return self.pyas_config.get(key, old_value)
            finally:
                with self.lock_config:
                    self._pending_config_update = None

    def get_config(self):
        with self.lock_config:
            cfg = self.pyas_config.copy()
            api_key = cfg.pop("api_key", None)
            cfg["api_key_configured"] = isinstance(api_key, str) and bool(api_key.strip())
            cfg["autostart_mode"] = self.autostart_mode
            cfg["upstream_tracked"] = UPSTREAM_TRACKED
            # 界面据此在版本号后挂「开发者模式」标识;不读生成文件时按普通模式
            import PYAS_Channel
            cfg["dev_channel"] = bool(PYAS_Channel.IS_DEV)

            # API Key 不出库:回传掩码,密文字段一并剔除
            from PYAS_AI import unprotect_ai_key
            encoded = str(cfg.get("ai_api_key_enc", "")).strip()
            cfg.pop("ai_api_key_enc", None)

            if encoded:
                try:
                    cfg["ai_api_key"] = mask_ai_key(unprotect_ai_key(encoded))
                except Exception:
                    cfg["ai_api_key"] = ""
            else:
                cfg["ai_api_key"] = mask_ai_key(str(cfg.get("ai_api_key", "")))

            rules = []

            if os.path.exists(self.path_rules):
                for f in os.listdir(self.path_rules):
                    if f.lower().endswith(".json"):
                        fp = os.path.join(self.path_rules, f)
                        rules.append({"file": fp, "time": os.path.getmtime(fp)})

            cfg["custom_rule"] = rules
            return cfg

    def reset_config(self):
        with self.lock_update:
            with self.lock_config:
                previous = self.pyas_config
                self.pyas_config = copy.deepcopy(self.pyas_default)
                self.pyas_config["language"] = self.detect_system_language()

                if self.save_config() is False:
                    self.pyas_config = previous
                    return False

                self.write_log("INFO", "Config Update", detail="Reset to default")

        return True
