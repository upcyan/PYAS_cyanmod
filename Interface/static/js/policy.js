/* Administrator policy setup is explicit; status reads never replay a write. */
document.addEventListener('DOMContentLoaded', () => {
    const copy = {
        en: { title: 'Administrator security policy', missing: 'No trusted policy is initialized. Review the default or old settings, then have an administrator authorize them (one-time setup).',
            pending: 'Waiting for administrator authorization or policy commit…', restart: 'Policy saved. PYAS must restart before it applies.',
            restartNow: 'Restart now', restarting: 'Restarting…',
            restartFailed: 'Restart failed. Close and reopen PYAS manually.',
            failed: 'Policy authorization or saving failed. No automatic retry was sent.', unknown: 'The commit result is unknown. Restart and check the policy before making more changes.',
            defaults: 'Review default policy', legacy: 'Review old settings', review: 'Review all security settings before saving.',
            warning: 'Old settings were user-writable and are not automatically trusted.', confirm: 'I have reviewed these settings', approve: 'Authorize and save', cancel: 'Cancel',
            unavailable: 'No valid settings are available to import.', cancelled: 'Administrator authorization was cancelled.',
            importBtn: 'Import old settings', importHint: 'An older configuration was found. Import it to restore your previous protection settings.',
            preparing: 'Loading the settings to review… (the first start initializes the engine first, usually 10–20 s)',
            reviewNote: 'After you confirm, Windows asks for administrator permission. PYAS restarts automatically once the policy is saved; protection switches stay locked until then.',
            raw: 'Show the raw settings', on: 'on', off: 'off', items: 'item(s)',
            groups: { protect: 'Protection switches', scan: 'Scanning and blocking', trust: 'Whitelist and preferences', cloud: 'Cloud and AI', other: 'Other settings' },
            labels: { process_switch: 'Process monitoring', document_switch: 'Real-time file protection', system_switch: 'System protection',
                network_switch: 'Network protection', suspend_switch: 'Suspend suspicious processes', load_switch: 'Module load protection',
                driver_switch: 'Driver protection', behavior_defense_switch: 'Behavior defense', canary_switch: 'Canary files',
                etw_attribution_switch: 'Process attribution', interactive_switch: 'Interactive blocking', suffix_switch: 'Scan by extension',
                extension_switch: 'Script extension detection', sensitive_switch: 'Sensitive file detection', cloud_switch: 'Cloud scanning',
                ai_assist_switch: 'AI assisted decisions', autostart_switch: 'Start with Windows', context_switch: 'Context menu',
                agent_switch: 'Agent hardening', suffix: 'Scan extensions', size: 'Cloud upload limit',
                interactive_timeout: 'Prompt timeout (s)', interactive_auto_block: 'Block on timeout' },
            locked: 'Locked until the administrator policy is initialized.' },
        zh: { title: '管理员安全策略', missing: '尚未初始化可信策略。请审核默认设置或旧配置，再由管理员授权保存（只需完成一次）。',
            pending: '正在等待管理员授权或确认保存结果…', restart: '策略已保存，需要重新启动 PYAS 后生效。',
            restartNow: '立即重新启动', restarting: '正在重新启动…',
            restartFailed: '重新启动失败，请手动关闭并重新打开 PYAS。',
            failed: '策略授权或保存失败，未自动重试。', unknown: '保存结果尚无法确认，请重新启动并核对策略后再操作。',
            defaults: '审核默认策略', legacy: '审核旧配置', review: '请逐项核对安全设置后再授权保存。',
            warning: '旧配置曾允许普通用户修改，不会被自动信任。', confirm: '我已审核以上设置', approve: '授权并保存', cancel: '取消',
            unavailable: '没有可导入的有效配置。', cancelled: '已取消管理员授权，未提交策略。',
            importBtn: '导入旧配置', importHint: '检测到旧版本配置，可导入恢复原有防护设置。',
            preparing: '正在读取待审核的安全设置…（首次启动需先完成引擎初始化，通常 10–20 秒）',
            reviewNote: '确认后 Windows 会请求管理员授权；保存成功后 PYAS 会自动重启生效，在此之前防护开关保持锁定。',
            raw: '查看原始设置', on: '开启', off: '关闭', items: '项',
            groups: { protect: '防护开关', scan: '扫描与拦截', trust: '白名单与偏好', cloud: '云端与 AI', other: '其他设置' },
            labels: { process_switch: '进程监控', document_switch: '文件实时防护', system_switch: '系统防护',
                network_switch: '网络防护', suspend_switch: '挂起可疑进程', load_switch: '模块加载防护',
                driver_switch: '驱动防护', behavior_defense_switch: '行为防护', canary_switch: '诱饵文件',
                etw_attribution_switch: '进程溯源', interactive_switch: '交互式拦截', suffix_switch: '按扩展名扫描',
                extension_switch: '脚本扩展检测', sensitive_switch: '敏感文件检测', cloud_switch: '云端查杀',
                ai_assist_switch: 'AI 辅助决策', autostart_switch: '开机自启', context_switch: '右键菜单',
                agent_switch: '智能体加固', suffix: '扫描扩展名', size: '云端上传上限',
                interactive_timeout: '交互超时(秒)', interactive_auto_block: '超时自动拦截' },
            locked: '管理员安全策略初始化前暂不可更改。' },
        tw: { title: '管理員安全策略', missing: '尚未初始化可信策略。請審核預設設定或舊配置，再由管理員授權儲存（只需完成一次）。',
            pending: '正在等待管理員授權或確認儲存結果…', restart: '策略已儲存，需要重新啟動 PYAS 後生效。',
            restartNow: '立即重新啟動', restarting: '正在重新啟動…',
            restartFailed: '重新啟動失敗，請手動關閉並重新開啟 PYAS。',
            failed: '策略授權或儲存失敗，未自動重試。', unknown: '儲存結果尚無法確認，請重新啟動並核對策略後再操作。',
            defaults: '審核預設策略', legacy: '審核舊配置', review: '請逐項核對安全設定後再授權儲存。',
            warning: '舊配置曾允許普通使用者修改，不會被自動信任。', confirm: '我已審核以上設定', approve: '授權並儲存', cancel: '取消',
            unavailable: '沒有可匯入的有效配置。', cancelled: '已取消管理員授權，未提交策略。',
            importBtn: '匯入舊設定', importHint: '偵測到舊版本設定，可匯入恢復原有防護設定。',
            preparing: '正在讀取待審核的安全設定…（首次啟動需先完成引擎初始化，通常 10–20 秒）',
            reviewNote: '確認後 Windows 會請求管理員授權；儲存成功後 PYAS 會自動重新啟動生效，在此之前防護開關保持鎖定。',
            raw: '檢視原始設定', on: '開啟', off: '關閉', items: '項',
            groups: { protect: '防護開關', scan: '掃描與攔截', trust: '白名單與偏好', cloud: '雲端與 AI', other: '其他設定' },
            labels: { process_switch: '進程監控', document_switch: '檔案即時防護', system_switch: '系統防護',
                network_switch: '網路防護', suspend_switch: '暫停可疑進程', load_switch: '模組載入防護',
                driver_switch: '驅動防護', behavior_defense_switch: '行為防護', canary_switch: '誘餌檔案',
                etw_attribution_switch: '進程溯源', interactive_switch: '互動式攔截', suffix_switch: '依副檔名掃描',
                extension_switch: '腳本副檔名偵測', sensitive_switch: '敏感檔案偵測', cloud_switch: '雲端查殺',
                ai_assist_switch: 'AI 輔助決策', autostart_switch: '開機自啟', context_switch: '右鍵選單',
                agent_switch: '智慧體強化', suffix: '掃描副檔名', size: '雲端上傳上限',
                interactive_timeout: '互動逾時(秒)', interactive_auto_block: '逾時自動攔截' },
            locked: '管理員安全策略初始化前暫不可更改。' },
    };
    const texts = () => /^zh/i.test(document.documentElement.lang)
        ? (/TW|HK|Hant/i.test(document.documentElement.lang) ? copy.tw : copy.zh) : copy.en;
    const panel = document.createElement('aside');
    panel.id = 'policy_status_panel'; panel.className = 'policy-status-panel hidden'; panel.setAttribute('role', 'status');
    const heading = document.createElement('strong'), message = document.createElement('p');
    message.id = 'policy_status_text';
    // 准备审阅数据与等待授权是两件事:前者要给出进度,别让用户以为已经弹了 UAC
    const spinner = document.createElement('span');
    spinner.className = 'policy-status-spinner'; spinner.setAttribute('aria-hidden', 'true');
    const line = document.createElement('div'); line.className = 'policy-status-line';
    line.append(spinner, message);
    const actions = document.createElement('div'); actions.className = 'policy-status-actions';
    const defaults = document.createElement('button'), legacy = document.createElement('button');
    const restart = document.createElement('button'), importBtn = document.createElement('button');
    defaults.id = 'policy_initialize_btn'; legacy.id = 'policy_migrate_btn';
    restart.id = 'policy_restart_btn'; importBtn.id = 'policy_import_btn';
    for (const button of [defaults, legacy, restart, importBtn]) { button.type = 'button'; button.className = 'action-btn modern-btn'; }
    restart.classList.add('hidden'); importBtn.classList.add('hidden');
    actions.append(defaults, legacy, restart, importBtn);
    panel.append(heading, line, actions); document.body.appendChild(panel);
    let active = true, epoch = 0, flight = null, status = null, busy = false, notice = '', restarting = false, phase = '';
    const disabled = new Map();
    const userKeys = new Set(['driver_alert_exempt', 'driver_home_hidden', 'dnd_switch']);
    const api = () => window.pywebview?.api;
    const setLockedLook = (element, locked) => {
        const label = element.closest('.toggle-switch');
        if (!label) return;
        // 禁用灰态与普通「关闭」必须一眼可辨,否则会被读成「开关坏了」
        label.classList.toggle('policy-locked', locked);
        label.title = locked ? texts().locked : '';
    };
    const updateControls = blocked => {
        for (const element of document.querySelectorAll('[data-config-key]')) {
            if (userKeys.has(element.dataset.configKey)) continue;
            if (blocked) {
                if (!disabled.has(element)) disabled.set(element, element.disabled);
                element.disabled = true;
                setLockedLook(element, true);
            }
        }
        if (!blocked) {
            for (const [element, previous] of disabled) {
                if (!element.dataset.pending) element.disabled = previous;
                setLockedLook(element, false);
            }
            disabled.clear();
        }
    };
    const render = value => {
        if (!value || typeof value.state !== 'string') return;
        status = value;
        const t = texts();
        const waiting = busy || ['authorizing', 'applying'].includes(value.state);
        const blocked = waiting || !value.initialized || ['restart_required', 'commit_unknown', 'unavailable'].includes(value.state);
        updateControls(blocked);
        // A saved policy is only read at startup, so restart_required offers exactly
        // one action: confirm and restart. Nothing else can move it forward.
        const needsRestart = value.state === 'restart_required';
        // 已初始化但旧配置仍在且未导入过:提供补导入口(升级时选了默认值的用户)
        const importable = value.initialized && value.state === 'ready' && !waiting
            && !needsRestart && value.legacy_available && !value.legacy_imported;
        const visible = waiting || value.state !== 'ready' || !!value.error || importable;
        panel.classList.toggle('hidden', !visible);
        heading.textContent = t.title;
        let text = !value.initialized ? t.missing : t.failed;
        if (waiting) text = phase === 'preparing' ? t.preparing : t.pending;
        else if (needsRestart) text = t.restart;
        else if (value.state === 'commit_unknown') text = t.unknown;
        else if (value.error) text = t.failed + ' ' + String(value.error);
        else if (importable) text = t.importHint;
        if (restarting) text = t.restarting;
        else if (notice) text = notice;
        if (message.textContent !== text) message.textContent = text;
        panel.dataset.phase = waiting && phase === 'preparing' ? 'preparing' : '';
        defaults.textContent = t.defaults; legacy.textContent = t.legacy;
        importBtn.textContent = t.importBtn;
        defaults.classList.toggle('hidden', needsRestart || value.initialized);
        legacy.classList.toggle('hidden', needsRestart || value.initialized);
        restart.classList.toggle('hidden', !needsRestart);
        importBtn.classList.toggle('hidden', !importable);
        restart.textContent = restarting ? t.restarting : t.restartNow;
        restart.disabled = restarting;
        const showActions = needsRestart || importable
            || (!value.initialized && !waiting && value.state !== 'commit_unknown');
        actions.classList.toggle('hidden', !showActions);
        defaults.disabled = legacy.disabled = waiting;
        importBtn.disabled = waiting;
    };
    const refresh = () => {
        const bridge = api();
        if (!active || typeof bridge?.get_policy_status !== 'function') return;
        if (flight && flight.bridge === bridge) return;
        const ticket = { bridge, epoch }; flight = ticket;
        Promise.resolve().then(() => bridge.get_policy_status()).then(value => {
            if (active && ticket.epoch === epoch && flight === ticket) render(value);
        }).catch(() => {}).finally(() => { if (flight === ticket) flight = null; });
    };
    // 审核既不能漏项,也不能把整段 JSON 直接铺给用户:先给分组摘要,
    // 原始 JSON 折在下面备查。所有值只用 textContent 落地,页面不解析策略内容。
    const GROUPS = [
        ['protect', key => /_switch$/.test(key)],
        ['scan', key => ['suffix', 'size', 'block_list', 'suppress_rules', 'alert_allow_rules', 'custom_rule', 'interactive_timeout', 'interactive_auto_block'].includes(key)],
        ['trust', key => ['white_list', 'driver_alert_exempt', 'driver_home_hidden', 'dnd_switch', 'theme', 'language', 'notify_channel', 'first_launch'].includes(key)],
        ['cloud', key => /^(cloud_|ai_|api_|agent_)/.test(key)],
        ['other', () => true],
    ];
    const humanSize = bytes => {
        const units = ['B', 'KB', 'MB', 'GB'];
        let size = Number(bytes), index = 0;
        while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
        return `${index === 0 ? size : Math.round(size)} ${units[index]}`;
    };
    const displayValue = (value, t, key) => {
        const clamp = text => text.length > 160 ? text.slice(0, 157) + '…' : text;
        if (typeof value === 'boolean') return value ? t.on : t.off;
        if (key === 'size' && Number.isFinite(Number(value))) return humanSize(value);
        if (Array.isArray(value)) return `${value.length} ${t.items}`;
        if (value && typeof value === 'object') return clamp(JSON.stringify(value));
        if (value === '' || value === null || value === undefined) return '—';
        return clamp(String(value));
    };
    const summaryOf = (values, t) => {
        const wrap = document.createElement('div');
        wrap.className = 'policy-review-summary'; wrap.id = 'policy_review_summary';
        const entries = Object.entries(values && typeof values === 'object' ? values : {});
        const consumed = new Set();
        for (const [name, match] of GROUPS) {
            const mine = entries.filter(([key]) => !consumed.has(key) && match(key));
            if (!mine.length) continue;
            mine.forEach(([key]) => consumed.add(key));
            const box = document.createElement('section'); box.className = 'policy-review-group';
            const head = document.createElement('h3'); head.textContent = t.groups[name];
            const list = document.createElement('ul');
            for (const [key, value] of mine) {
                const item = document.createElement('li');
                item.append(document.createTextNode((t.labels[key] || key) + ': ' + displayValue(value, t, key)));
                if (typeof value === 'boolean') item.classList.toggle('policy-review-on', value);
                list.append(item);
            }
            box.append(head, list); wrap.append(box);
        }
        return wrap;
    };
    const review = (values, old) => new Promise(resolve => {
        const t = texts(), dialog = document.createElement('dialog');
        dialog.className = 'policy-review-dialog'; dialog.id = 'policy_review_dialog';
        const title = document.createElement('h2'); title.textContent = t.title;
        const notice = document.createElement('p');
        notice.textContent = (old ? t.warning + ' ' : '') + t.review + ' ' + t.reviewNote;
        const pre = document.createElement('pre'); pre.id = 'policy_review_values'; pre.textContent = JSON.stringify(values, null, 2);
        const raw = document.createElement('details'); raw.className = 'policy-review-raw';
        const rawSummary = document.createElement('summary'); rawSummary.textContent = t.raw;
        raw.append(rawSummary, pre);
        const label = document.createElement('label'), confirm = document.createElement('input');
        confirm.type = 'checkbox'; confirm.id = 'policy_review_confirm'; label.append(confirm, document.createTextNode(t.confirm));
        const approve = document.createElement('button'), cancel = document.createElement('button');
        approve.id = 'policy_review_approve'; approve.textContent = t.approve; approve.disabled = true;
        cancel.id = 'policy_review_cancel'; cancel.textContent = t.cancel;
        for (const button of [approve, cancel]) { button.type = 'button'; button.className = 'action-btn modern-btn'; }
        confirm.addEventListener('change', () => { approve.disabled = !confirm.checked; });
        let accepted = false;
        approve.addEventListener('click', () => {
            if (approve.disabled || !confirm.checked) return;
            accepted = true; dialog.close();
        });
        cancel.addEventListener('click', () => dialog.close());
        dialog.addEventListener('close', () => { dialog.remove(); resolve(accepted); }, { once: true });
        const row = document.createElement('div'); row.className = 'policy-status-actions'; row.append(cancel, approve);
        dialog.append(title, notice, summaryOf(values, t), raw, label, row); document.body.appendChild(dialog); dialog.showModal();
    });
    // 首次安装时引擎初始化会占住 Python 桥,预览请求要尽早发出并在后台等结果:
    // 用户点「审核」时通常已经拿到,不必再等一次往返。
    let previewFlight = null;
    const defaultPreview = bridge => {
        if (!previewFlight) {
            previewFlight = Promise.resolve().then(() => bridge.get_policy_defaults_preview())
                .catch(() => { previewFlight = null; return null; });
        }
        return previewFlight;
    };
    const warmPreview = () => {
        const bridge = api();
        if (bridge && typeof bridge.get_policy_defaults_preview === 'function') defaultPreview(bridge);
    };
    const setup = async old => {
        if (busy || status?.initialized || !active) return;
        const bridge = api(), view = epoch;
        if (!bridge) return;
        notice = ''; phase = 'preparing'; busy = true; render(status || { state: 'not_initialized', initialized: false });
        try {
            const preview = await (old ? bridge.get_policy_migration_preview() : defaultPreview(bridge));
            if (view !== epoch || !active) return;
            if (!preview?.available) { notice = texts().unavailable; return; }
            phase = ''; busy = false; render(status);
            if (!await review(preview.values, old) || view !== epoch || !active) return;
            busy = true; render(status);
            const result = await bridge.initialize_security_policy(old, preview.digest || null);
            if (view !== epoch || !active) return;
            epoch++; // invalidate status reads captured before this write completed
            if (result?.ok) render({ state: 'restart_required', initialized: true });
            else {
                const state = result?.state || status?.state || 'commit_failed';
                const detail = result?.detail || status?.error || result?.error || '';
                notice = result?.cancelled ? texts().cancelled : '';
                render({state, initialized: false, error: String(detail)});
            }
        } catch (error) {
            if (view === epoch && active) notice = texts().failed;
        } finally { phase = ''; busy = false; if (status) render(status); refresh(); }
    };
    // Reached two ways: the backend reports that shutdown was refused, or the
    // guard below expires because this page is still alive long after a restart
    // should have destroyed it. Either way the button must not stay stuck off.
    const restartFailed = () => {
        restarting = false; notice = texts().restartFailed;
        render({ state: 'restart_required', initialized: true });
    };
    window.pyasPolicyRestartFailed = restartFailed;
    defaults.addEventListener('click', () => setup(false));
    legacy.addEventListener('click', () => setup(true));
    // 策略已初始化后的补导:与初始化同一套「预览-审核-授权」,只是入口常驻
    importBtn.addEventListener('click', async () => {
        if (busy || !active) return;
        const bridge = api(), view = epoch;
        if (!bridge || typeof bridge.import_legacy_policy !== 'function') return;
        notice = ''; busy = true; render(status);
        try {
            const preview = await bridge.get_policy_migration_preview();
            if (view !== epoch || !active) return;
            if (!preview?.available) { notice = texts().unavailable; return; }
            busy = false; render(status);
            if (!await review(preview.values, true) || view !== epoch || !active) return;
            busy = true; render(status);
            const result = await bridge.import_legacy_policy(preview.digest || null);
            if (view !== epoch || !active) return;
            epoch++;
            if (result?.ok) render({ state: 'restart_required', initialized: true });
            else {
                const state = result?.state || status?.state || 'commit_failed';
                const detail = result?.detail || status?.error || result?.error || '';
                notice = result?.cancelled ? texts().cancelled : '';
                render({ state, initialized: true, error: String(detail) });
            }
        } catch (error) {
            if (view === epoch && active) notice = texts().failed;
        } finally { busy = false; if (status) render(status); refresh(); }
    });
    restart.addEventListener('click', () => {
        if (restarting) return;
        // The only action this state offers: confirm and restart. It stays
        // disabled while the process tears down, so it cannot be pressed twice.
        restarting = true; notice = '';
        render({ state: 'restart_required', initialized: true });
        setTimeout(() => { if (restarting) restartFailed(); }, 25000);
        // 新策略里的防护开关(进程溯源/行为防护)需要管理员令牌,重启必须提权;
        // 旧后端没有该方法时退回同级重启
        Promise.resolve()
            .then(() => api()?.restart_to_apply_policy?.() ?? api()?.restart_application?.())
            .then(result => {
                if (result === true) return;   // the launcher takes over after this process exits
                restartFailed();
            }).catch(restartFailed);
    });
    // 首次安装只主动弹一次:策略未初始化时自动打开审核对话框,把需要提权的
    // 默认防护(进程溯源/行为防护)一次性交给用户授权;取消后本次安装不再打扰
    if (!localStorage.getItem('pyas_policy_offer_shown')) {
        localStorage.setItem('pyas_policy_offer_shown', '1');
        const offerOnce = () => {
            // 升级场景优先引导导入旧配置:老用户已启用的防护不该被默认值悄悄覆盖
            if (status && !status.initialized && status.state === 'not_initialized')
                setup(!!status.legacy_available);
        };
        setTimeout(offerOnce, 1200);
    }
    window.addEventListener('pywebviewready', () => { warmPreview(); refresh(); });
    window.addEventListener('pyas-policy-refresh', refresh);
    let timer = setInterval(refresh, 1000);
    window.addEventListener('pagehide', () => {
        active = false; epoch++; clearInterval(timer); previewFlight = null;
        document.getElementById('policy_review_dialog')?.close();
    });
    window.addEventListener('pageshow', () => { active = true; epoch++; clearInterval(timer); timer = setInterval(refresh, 1000); warmPreview(); refresh(); });
    refresh();
});
