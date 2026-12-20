"""Fork-owned preflight guards; upstream engines/drivers are not rewritten."""
import copy
import hashlib
import json
import logging
import os
import threading
import time
from PYAS_Policy import (POLICY_KEYS, USER_KEYS, PolicyDenied, bounded_json, policy_values,
                         white_list_identity)


def _append_missing_white_list(candidate, defaults):
    """把默认白名单并入候选策略,同一路径只留一条。

    默认项是 {file, is_dir, time: 0}:整串比较时它和用户那条(带时间戳)不相等,
    迁移/初始化各并一次,白名单页就会出现两条同路径、一条没有日期。
    """
    existing = {white_list_identity(item) for item in candidate.get('white_list', [])}
    for item in defaults:
        key = white_list_identity(item)
        if key and key in existing:
            continue
        candidate.setdefault('white_list', []).append(copy.deepcopy(item))
        if key:
            existing.add(key)


# 用户在首次策略授权时拒绝:需提权的防护保持关闭(运行时显示值,见
# initialize_security_policy 的取消分支)。detail 写时本地化。
_BASIC_MODE_TEXTS = {
    'traditional_switch': '未授權管理員權限，進程溯源與行為防護保持關閉（基礎防護不受影響）',
    'simplified_switch': '未授权管理员权限，进程溯源与行为防护保持关闭（基础防护不受影响）',
    'english_switch': 'Administrator rights not granted; process attribution and behavior defense stay off (basic protection unaffected)',
    'japanese_switch': '管理者権限が許可されなかったため、プロセス追跡とビヘイビア防御はオフのままです（基本保護には影響しません）',
    'korean_switch': '관리자 권한이 허용되지 않아 프로세스 추적과 행동 방어는 꺼진 상태로 유지됩니다(기본 보호에는 영향 없음)',
    'french_switch': "Droits administrateur non accordés ; traçage de processus et défense comportementale restent désactivés (la protection de base n'est pas affectée)",
    'spanish_switch': 'Permisos de administrador no concedidos; el rastreo de procesos y la defensa conductual permanecen desactivados (la protección básica no se ve afectada)',
    'hindi_switch': 'व्यवस्थापक अधिकार स्वीकृत नहीं; प्रक्रिया ट्रेसिंग और व्यवहार रक्षा बंद रहेंगी (बुनियादी सुरक्षा अप्रभावित)',
    'arabic_switch': 'لم تُمنح صلاحيات المسؤول؛ يبقى تتبع العمليات والحماية السلوكية مغلقين (الحماية الأساسية غير متأثرة)',
    'russian_switch': 'Права администратора не предоставлены; отслеживание процессов и поведенческая защита остаются выключенными (базовая защита не затронута)',
    'slovenian_switch': 'Skrbniške pravice niso odobrene; sledenje procesom in vedenjska zaščita ostajajo izklopljeni (osnovna zaščita ni prizadeta)',
}

class PolicyAccessMixin:
    # 打开即需要管理员令牌的防护开关:非提权下切换值随正常路径持久化,
    # 授权(一次 UAC)由策略 helper 提交,提交后 helper 以管理员拉起新实例,
    # 重启后由引擎初始化接管 —— 不再有第二次 UAC 和进程内必败的启动尝试
    ELEVATION_SWITCHES = frozenset({'etw_attribution_switch', 'behavior_defense_switch'})

    def _load_scoped_config(self):
        import atexit
        from PYAS_Policy import PolicyStore
        from PYAS_PolicyWindows import WindowsPolicyBackend
        defaults = copy.deepcopy(self.pyas_default)
        defaults['language'] = self.detect_system_language()
        # Preserve the fork's explicit self-component entries without a startup
        # policy mutation or an unsolicited UAC prompt.
        own_files = [getattr(self, 'file_pyas', '')]
        if getattr(self, 'path_pyas', ''):
            own_files.append(os.path.join(self.path_pyas, 'PYAS_Menu.exe'))
        for path in own_files:
            if path and os.path.isfile(path):
                path = os.path.abspath(path)
                # 按路径比较(大小写不敏感),否则同一文件会被当成两条
                if not any(white_list_identity(item) == white_list_identity(path)
                           for item in defaults.get('white_list', [])):
                    defaults.setdefault('white_list', []).append({'file': path, 'is_dir': False, 'time': 0})
        try:
            factory = getattr(self, '_policy_backend_factory', WindowsPolicyBackend)
            backend = factory(self)
            store = PolicyStore(defaults, backend)
            self._policy_store = store
            self.pyas_config = store.load()
            self.file_config = backend.policy_file
            atexit.register(store.close)
        except Exception as error:
            # Never fall back to the old globally writable configuration.
            self._policy_store = None
            self._policy_error = str(error)
            self.pyas_config = defaults
            from PYAS_Policy import BOOL_KEYS
            for key in BOOL_KEYS:
                self.pyas_config[key] = False
            self._policy_notice('Protected policy is unavailable')

    def init_whitelist(self):
        if not getattr(self, '_policy_required', False):
            return super().init_whitelist()
        from PYAS_ComponentTrust import component_digest
        self._menu_component_digest = component_digest(os.path.join(self.path_pyas, 'PYAS_Menu.exe'))
        # Self paths were part of the reviewed default/import proposal. Never
        # silently rewrite an administrator's whitelist during engine startup.

    def get_config(self):
        result = super().get_config()
        result['policy_status'] = self.get_policy_status()
        return result

    def _policy_call(self, scope, callback, failure=False, operation='change', initialize=False,
                     relaunch_pid=None):
        store = getattr(self, '_policy_store', None)
        if store is None:
            return failure if getattr(self, '_policy_required', False) else callback()
        existing = getattr(store.local, 'lease', None)
        scope = frozenset(scope)
        if existing:
            if not scope.issubset(existing.scope): return failure
            previous_user_only = getattr(store.local, 'user_only', False)
            store.local.user_only = False
            try: return callback()
            finally: store.local.user_only = previous_user_only
        try:
            # 说明必须走在 UAC 之前(实测 2026-12-13 用户反馈步骤颠倒:授权
            # 窗口先弹,「需要管理员权限」的说明事后才到)。带 relaunch_pid
            # 即代表本次会经提权助手触发 UAC —— 先发说明通知并留出托盘渲染
            # 时间,再发起提权。已有租约/无 relaunch_pid 的路径不弹 UAC,不发。
            if relaunch_pid and not getattr(self, 'closing', False):
                from PYAS_ETW import ETW_LOG_TEXTS

                self._policy_apply_overlay(True)
                self.dispatch_notification(
                    self._loc(ETW_LOG_TEXTS["relaunch_toast_title"]),
                    self._loc(ETW_LOG_TEXTS["relaunch_pre_uac_body"]),
                )
                # UAC 走安全桌面,通知需要先完成渲染;短暂让路一次
                time.sleep(1.2)
            lease = store.begin(scope, operation, initialize, relaunch_pid)
            self._policy_apply_overlay(False)
        except (PolicyDenied, OSError, ValueError) as error:
            self._policy_apply_overlay(False)
            self._policy_notice(str(error))
            return failure
        previous_user_only = getattr(store.local, 'user_only', False)
        store.local.user_only = False
        try:
            if getattr(self, 'closing', False): return failure
            result = callback()
            # helper 已按请求以管理员拉起新实例(等本 pid 退出):尽快让位,
            # 让 launcher 的等待立即满足。提交失败时 helper 不会拉起,不退出。
            # 先弹托盘提示,否则旧窗口消失的 ~10 秒空窗会被当成闪退
            if relaunch_pid and result not in (None, False) and getattr(lease, 'committed', False):
                from PYAS_ETW import ETW_LOG_TEXTS

                # 留下待办标记:提权重启后的新实例(此时有权限)补打快捷方式
                # 的"以管理员身份运行"属性,日常启动不再退回普通权限
                try:
                    from PYAS_DataPaths import user_data_dir

                    with open(os.path.join(user_data_dir(), 'flag_shortcuts.pending'), 'w') as handle:
                        handle.write('1')
                except OSError:
                    pass

                self.dispatch_notification(
                    self._loc(ETW_LOG_TEXTS["relaunch_toast_title"]),
                    self._loc(ETW_LOG_TEXTS["relaunch_toast_body"]),
                )
                logging.getLogger('PYAS.Policy').info(
                    'relaunch scheduled after commit (scope=%s, pid=%s)',
                    ','.join(sorted(scope)), relaunch_pid,
                )
                self.start_daemon_thread(self._restart_after_reply)
            else:
                logging.getLogger('PYAS.Policy').info(
                    'relaunch skipped: relaunch_pid=%s committed=%s result=%r',
                    bool(relaunch_pid), getattr(lease, 'committed', None), result,
                )
            return result
        finally:
            store.local.user_only = previous_user_only
            store.finish(lease)

    def _policy_apply_overlay(self, show):
        """授权应用期的窗口内遮罩:UAC 允许到提权窗口接管之间有数秒空窗
        (助手提交策略 + 等待旧实例退出 + 新实例拉起),窗口没有任何变化时
        会被当成假死(实测 2026-12-20 反馈)。旧窗口此刻仍然可见,应用内
        遮罩比托盘通知更显眼;WebView2 已释放时静默跳过。"""
        try:
            event = 'pyas-policy-applying' if show else 'pyas-policy-applied'
            evaluate = getattr(self, 'evaluate_js_safe', None)

            if evaluate:
                evaluate('document.dispatchEvent(new Event("%s"))' % event)
        except Exception:
            pass

    def _policy_notice(self, message):
        if hasattr(self, 'write_log'):
            self.write_log('WARN', 'Policy Authorization', detail=str(message)[:300], success=False)

    def _user_data_call(self, callback):
        store = getattr(self, '_policy_store', None)
        if store is None: return callback()
        previous = getattr(store.local, 'user_only', False)
        store.local.user_only = True
        try: return callback()
        finally: store.local.user_only = previous

    def record_ai_token_usage(self, model, tokens, requests=1):
        target = super().record_ai_token_usage
        return self._user_data_call(lambda: target(model, tokens, requests))

    def reset_ai_token_usage(self, model=None):
        target = super().reset_ai_token_usage
        return self._user_data_call(lambda: target(model))

    def update_config(self, key, value):
        target = super().update_config
        if key in USER_KEYS:
            return self._user_data_call(lambda: target(key, value))
        if key not in POLICY_KEYS:
            # 带上键名:这类问题的唯一线索就是这条日志(2026-10-22 溯源/行为
            # 防护开关冻结,排查时无键名只能全仓翻 schema)
            self._policy_notice(f'Unknown configuration field: {key}')
            return self.pyas_config.get(key)
        # Coupled menu fallback is still part of this explicit authorization.
        scope = {'context_switch', 'classic_menu_switch'} if key in ('context_switch', 'classic_menu_switch') else {key}
        def update():
            result = target(key, value)
            # A runtime failure may already have the requested value while its
            # desired machine policy differs; persist only that authorized scope.
            if self.pyas_config.get(key) == value:
                if not self.save_config(): return self.pyas_config.get(key)
            return result
        from PYAS_ETW import is_elevated

        relaunch = (
            key in self.ELEVATION_SWITCHES and bool(value)
            and not is_elevated()
        )
        return self._policy_call(scope, update, self.pyas_config.get(key), 'setting:' + key,
                                 relaunch_pid=os.getpid() if relaunch else None)

    def reset_config(self):
        target = super().reset_config
        return self._policy_call(POLICY_KEYS, target, False, 'reset')

    def save_ai_config(self, base_url=None, model=None, provider_mode=None, api_key=None):
        target = super().save_ai_config
        return self._policy_call({'ai_base_url', 'ai_model', 'ai_provider_mode', 'ai_api_key', 'ai_api_key_enc'},
            lambda: target(base_url, model, provider_mode, api_key),
            {'ok': False, 'error': 'administrator_authorization_required'}, 'ai-model')

    def manage_named_list(self, list_key, files, action='add', lock_func=None):
        target = super().manage_named_list
        if list_key == 'quarantine':
            # In-place quarantine session data never creates an allow rule.
            return self._user_data_call(lambda: target(list_key, files, action, lock_func))
        if list_key not in ('white_list', 'block_list', 'custom_rule'): return 0
        return self._policy_call({list_key}, lambda: target(list_key, files, action, lock_func), 0, 'list:' + list_key)

    def remove_list_items(self, list_key, paths_to_remove):
        target = super().remove_list_items
        if list_key == 'quarantine': return self._user_data_call(lambda: target(list_key, paths_to_remove))
        if list_key not in ('white_list', 'block_list', 'custom_rule'): return False
        # Realtime quarantine checks this path even when no whitelist entry exists.
        if list_key == 'white_list':
            requested = self.norm_path(paths_to_remove or [], must_exist=False)
            if isinstance(requested, str): requested = [requested]
            normalized = {os.path.normcase(p) for p in requested if p}
            with self.lock_config:
                entries = list(self.pyas_config.get('white_list', []))
            if not any(os.path.normcase(str(x.get('file', '') if isinstance(x, dict) else x)) in normalized for x in entries):
                return False
        return self._policy_call({list_key}, lambda: target(list_key, paths_to_remove), False, 'remove:' + list_key)

    def add_popup_rule(self, rule):
        target = super().add_popup_rule
        return self._policy_call({'block_list'}, lambda: target(rule), False, 'popup-rule')

    def remove_popup_rules(self, identifiers):
        target = super().remove_popup_rules
        return self._policy_call({'block_list'}, lambda: target(identifiers), False, 'remove-popup-rule')

    def _remember_alert_decisions(self, requests, choice, repeat=False):
        """合并告警的一次裁决:永久允许只弹一次 UAC,里面把每条规则都写掉。"""
        items = [item for item in requests if getattr(item, 'rule', None)]

        if not items:
            return False

        if choice != 'permanent':
            return super()._remember_alert_decisions(items, choice, repeat)

        target = super()._remember_alert_decisions
        return self._policy_transaction({'alert_allow_rules'},
                                       lambda: target(items, choice, repeat),
                                       False, 'permanent-allow')

    def _policy_transaction(self, scope, callback, failure=False, operation='change'):
        """一次授权、一次提交:callback 里的多次 save 先暂存,最后统一落盘。"""
        store = getattr(self, '_policy_store', None)

        if store is None:
            return failure if getattr(self, '_policy_required', False) else callback()

        scope = frozenset(scope)
        existing = getattr(store.local, 'lease', None)

        # 已经在授权/事务里:直接执行,提交由外层负责
        if existing:
            return callback() if scope.issubset(existing.scope) else failure

        try:
            lease = store.begin(scope, operation, False)
        except (PolicyDenied, OSError, ValueError) as error:
            self._policy_notice(str(error))
            return failure

        previous_user_only = getattr(store.local, 'user_only', False)
        store.local.user_only = False
        store.begin_stage()

        try:
            result = callback()

            if result is False:
                store.rollback_stage()
                return failure

            if not store.commit_stage():
                store.rollback_stage()
                return failure

            return result
        finally:
            store.rollback_stage()  # 幂等:commit_stage 已经关掉暂存时什么都不做
            store.local.user_only = previous_user_only
            store.finish(lease)

    def _remember_suppression(self, request, reason, note, scope):
        target = super()._remember_suppression
        return self._policy_call({'suppress_rules'}, lambda: target(request, reason, note, scope), False, 'false-positive')

    def _remember_alert_decision(self, request, choice, repeat=False):
        target = super()._remember_alert_decision
        if choice != 'permanent': return target(request, choice, repeat)
        return self._policy_call({'alert_allow_rules'}, lambda: target(request, choice, repeat), False, 'permanent-allow')

    def delete_release_record(self, kind, ident):
        target = super().delete_release_record
        field = {'permanent': 'alert_allow_rules', 'suppress': 'suppress_rules'}.get(kind)
        if not field: return False
        return self._policy_call({field}, lambda: target(kind, ident), False, 'remove-release')

    def clear_release_records(self, kind=None):
        target = super().clear_release_records
        return self._policy_call({'alert_allow_rules', 'suppress_rules'}, lambda: target(kind), False, 'clear-releases')

    def clear_alert_decisions(self):
        target = super().clear_alert_decisions
        return self._policy_call({'alert_allow_rules'}, target, False, 'clear-permanent')

    def delete_suppression_rule(self, rule_id):
        target = super().delete_suppression_rule
        return self._policy_call({'suppress_rules'}, lambda: target(rule_id), False, 'remove-false-positive')

    def resolve_ai_rule_draft(self, draft_id, approve):
        target = super().resolve_ai_rule_draft
        if not approve: return self._user_data_call(lambda: target(draft_id, approve))
        return self._policy_call({'suppress_rules'}, lambda: target(draft_id, approve), False, 'approve-ai-draft')

    def generate_ai_rule_drafts(self):
        target = super().generate_ai_rule_drafts
        return self._user_data_call(target)

    def get_policy_status(self):
        store = getattr(self, '_policy_store', None)
        if not store: return {'state': 'unavailable', 'initialized': False,
                              'legacy_available': False, 'legacy_imported': True}
        status = store.snapshot()
        # 存在性在 backend 构造时探测一次;这条 1 秒轮询不读不可信旧文件,
        # 预览值由用户显式点击时单独读取
        status['legacy_available'] = bool(getattr(store.backend, 'legacy_present', False))
        with self.lock_config:
            status['legacy_imported'] = bool(self.pyas_config.get('legacy_imported'))
        return status

    def _legacy_policy_candidate(self):
        store = getattr(self, '_policy_store', None)
        if not store: return None
        try:
            raw = store.backend.read_legacy()
            if len(raw) > 2 * 1024 * 1024: return None
            data = json.loads(raw.decode('utf-8-sig'))
            if not isinstance(data, dict): return None
            candidate = {key: copy.deepcopy(value) for key, value in data.items() if key in POLICY_KEYS}
            # Legacy plaintext credentials are converted in the original user's token.
            if candidate.get('ai_api_key'):
                from PYAS_AI import protect_ai_key
                candidate['ai_api_key_enc'] = protect_ai_key(str(candidate['ai_api_key']))
                candidate['ai_api_key'] = ''
            policy_values(candidate)
            user_data = {key: copy.deepcopy(value) for key, value in data.items() if key in USER_KEYS}
            return candidate, hashlib.sha256(raw).hexdigest(), user_data
        except (OSError, ValueError, TypeError): return None

    def get_policy_defaults_preview(self):
        # 默认策略在 store 生命周期内不会变,界面一就绪就会预取这条,之后再点
        # 「审核」直接命中缓存,不必在引擎初始化占着桥的时候再走一次往返。
        cached = getattr(self, '_policy_defaults_preview', None)
        if cached is not None: return cached
        store = getattr(self, '_policy_store', None)
        if store is None: return {'available': False}
        values = policy_values(store.defaults)
        for key in ('api_key', 'ai_api_key', 'ai_api_key_enc'):
            if values.get(key): values[key] = '[redacted]'
        result = {'available': True, 'values': values}
        self._policy_defaults_preview = result
        return result

    def get_policy_migration_preview(self):
        source = self._legacy_policy_candidate()
        if source is None: return {'available': False}
        candidate, digest, user_data = source
        candidate = {**policy_values(self._policy_store.defaults), **candidate}
        _append_missing_white_list(candidate, self._policy_store.defaults.get('white_list', []))
        safe = copy.deepcopy(candidate)
        for key in ('api_key', 'ai_api_key', 'ai_api_key_enc'):
            if safe.get(key): safe[key] = '[redacted]'
        return {'available': True, 'digest': digest, 'values': {'security_policy': safe, 'user_data': user_data}}

    def initialize_security_policy(self, import_legacy=False, digest=None):
        store = getattr(self, '_policy_store', None)
        if store is None or store.revision is not None:
            return {'ok': False, 'error': 'already_initialized_or_unavailable'}
        candidate = copy.deepcopy(store.defaults)
        user_data = {}
        if import_legacy:
            source = self._legacy_policy_candidate()
            if source is None or source[1] != digest:
                return {'ok': False, 'error': 'legacy_configuration_changed'}
            candidate.update(source[0])
            user_data = source[2]
            _append_missing_white_list(candidate, store.defaults.get('white_list', []))
        # 无论导入还是默认,初始化本身就是一次对旧配置的明确取舍:
        # 标记后设置页不再继续提供「导入旧配置」入口
        user_data = {**user_data, 'legacy_imported': True}
        values = policy_values(candidate)
        def initialize():
            with self.lock_config:
                previous = copy.deepcopy(self.pyas_config)
                self.pyas_config.update(values)
                self.pyas_config.update(user_data)
                try:
                    ok = self.save_config()
                finally:
                    # Do not display unstarted protections as active. Restart
                    # loads approved desired settings through the existing engine.
                    for key in POLICY_KEYS:
                        if key in previous: self.pyas_config[key] = previous[key]
                        else: self.pyas_config.pop(key, None)
            if ok:
                store.status = {'state': 'restart_required', 'error': ''}
                return {'ok': True, 'restart_required': True}
            return {'ok': False, 'error': 'policy_commit_failed'}
        from PYAS_ETW import is_elevated

        result = self._policy_call(POLICY_KEYS, initialize,
            {'ok': False, 'error': 'administrator_authorization_required'}, 'initialize', initialize=True,
            relaunch_pid=os.getpid() if not is_elevated() else None)
        if not result.get('ok'):
            status = store.snapshot()
            result = {**result, 'state': status['state'], 'detail': status.get('error', ''),
                      'cancelled': status.get('cancelled', False)}
            if result['detail'] and result['error'] == 'policy_commit_failed':
                self._policy_notice(result['detail'])
            if result.get('cancelled'):
                # 用户拒绝授权:需提权的防护保持关闭并让界面如实显示(仅运行时
                # 显示值,不落盘 —— 下次启动策略仍未初始化时会再次提供选择)
                with self.lock_config:
                    for key in ('etw_attribution_switch', 'behavior_defense_switch'):
                        self.pyas_config[key] = False
                self.write_log('INFO', 'Policy Authorization', detail=self._loc(_BASIC_MODE_TEXTS))
        return result

    def import_legacy_policy(self, digest=None):
        """策略已初始化后补导旧配置:与初始化同一套「审核-授权-提交」,
        提交后同样要重启才生效。升级首启选了默认策略的用户由此找回原设置。"""
        store = getattr(self, '_policy_store', None)
        if store is None or store.revision is None:
            return {'ok': False, 'error': 'not_initialized_or_unavailable'}
        source = self._legacy_policy_candidate()
        if source is None or source[1] != digest:
            return {'ok': False, 'error': 'legacy_configuration_changed'}
        candidate = copy.deepcopy(store.defaults)
        candidate.update(source[0])
        _append_missing_white_list(candidate, store.defaults.get('white_list', []))
        values = policy_values(candidate)
        user_data = {**source[2], 'legacy_imported': True}

        def apply_import():
            with self.lock_config:
                previous = copy.deepcopy(self.pyas_config)
                self.pyas_config.update(values)
                self.pyas_config.update(user_data)
                try:
                    ok = self.save_config()
                finally:
                    # 与初始化同理:重启前不把未运行的防护显示为已开启
                    for key in POLICY_KEYS:
                        if key in previous: self.pyas_config[key] = previous[key]
                        else: self.pyas_config.pop(key, None)
            if ok:
                store.status = {'state': 'restart_required', 'error': ''}
                return {'ok': True, 'restart_required': True}
            return {'ok': False, 'error': 'policy_commit_failed'}

        from PYAS_ETW import is_elevated

        result = self._policy_call(POLICY_KEYS, apply_import,
            {'ok': False, 'error': 'administrator_authorization_required'}, 'import-legacy',
            relaunch_pid=os.getpid() if not is_elevated() else None)
        if not result.get('ok'):
            status = store.snapshot()
            result = {**result, 'state': status['state'], 'detail': status.get('error', ''),
                      'cancelled': status.get('cancelled', False)}
        return result
