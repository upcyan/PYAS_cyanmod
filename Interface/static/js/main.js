['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
    document.addEventListener(eventName, e => {
        e.preventDefault();
    });
});

window.addEventListener('error', (e) => {
    try { window.pywebview?.api?.report_ui_error('runtime-js', String(e.message || e)); } catch (_) {}
});

document.addEventListener('DOMContentLoaded', () => {
    const { dict, langMap, logActionAliases } = window.AppI18n;

    const appState = {
        lang: "english_switch",
        theme: "system_switch",
        scanning: false,
        firstLaunch: false,
        taskmgrTimer: null,
        taskmgrActive: false,
        netmonTimer: null,
        netmonActive: false,
        virusMap: new Map(),
        virusResults: [],
        junkList: [],
        upstreamTracked: "3.7.0",
        configCache: null
    };

    const menuTextMap = {
        traditional_switch: {
            modern: '已添加新版選單', legacy: '已添加傳統選單', disabled: '未添加右鍵選單', pending: '正在確認選單狀態', failed: '右鍵選單添加失敗',
            title: '新版右鍵選單添加失敗', fallback: '已回退至傳統選單，可在「顯示更多選項」中使用掃描。',
            certificate: 'Windows 不信任此選單包的簽名憑證（0x800B0109）。', reason: '失敗原因：'
        },
        simplified_switch: {
            modern: '已添加新版菜单', legacy: '已添加传统菜单', disabled: '未添加右键菜单', pending: '正在确认菜单状态', failed: '右键菜单添加失败',
            title: '新版右键菜单添加失败', fallback: '已回退至传统菜单，可在“显示更多选项”中使用扫描。',
            certificate: 'Windows 不信任此菜单包的签名证书（0x800B0109）。', reason: '失败原因：'
        },
        english_switch: {
            modern: 'Modern menu added', legacy: 'Original menu added', disabled: 'Context menu disabled', pending: 'Checking menu status', failed: 'Context menu registration failed',
            title: 'Modern context menu registration failed', fallback: 'Scanning is available in the original menu under “Show more options”.',
            certificate: 'Windows does not trust the menu package signing certificate (0x800B0109).', reason: 'Reason: '
        }
    };
    const menuTexts = () => menuTextMap[appState.lang] || menuTextMap.english_switch;
    let menuStatusInFlight = false;
    const renderMenuStatus = () => {
        const label = document.getElementById('context_menu_status');
        if (label) label.textContent = menuTexts()[appState.menuMode || 'pending'];
    };
    window.refreshContextMenuStatus = async () => {
        const api = window.pywebview?.api;
        if (!api?.get_context_menu_status || menuStatusInFlight) return;
        menuStatusInFlight = true;
        try {
            const status = await api.get_context_menu_status();
            appState.menuMode = status.mode;
            renderMenuStatus();
            if (status.notice) {
                const text = menuTexts();
                const reason = /0x800b0109/i.test(status.notice) ? text.certificate + '\n\n' + status.notice : status.notice;
                await api.show_alert(text.title, (status.mode === 'legacy' ? text.fallback + '\n\n' : '') + text.reason + reason, 'warning');
            }
        } catch (error) { console.error('Menu status failed', error); }
        finally { menuStatusInFlight = false; }
    };

    const reverseI18nMap = Object.entries(dict["traditional_switch"]).reduce((acc, [key, val]) => {
        acc[val] = key;
        return acc;
    }, {});

    const initI18nKeys = () => {
        document.querySelectorAll("[data-i18n]").forEach(el => {
            let key = el.getAttribute('data-i18n');
            if (!key) {
                const text = el.textContent.trim();
                key = reverseI18nMap[text] || text;
                el.setAttribute('data-i18n', key);
            }
            el.dataset.originText = el.textContent.trim();
        });
        document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
            let key = el.getAttribute('data-i18n-placeholder');
            if (reverseI18nMap[key]) {
                el.setAttribute('data-i18n-placeholder', reverseI18nMap[key]);
            }
            el.dataset.originPlaceholder = el.getAttribute('placeholder');
        });
        document.querySelectorAll("option[data-i18n]").forEach(el => {
            let key = el.getAttribute('data-i18n');
            if (!key) {
                const text = el.textContent.trim();
                key = reverseI18nMap[text] || text;
                el.setAttribute('data-i18n', key);
            }
        });
    };

    let openCustomSelect = null;
    let customSelectSeq = 0;

    const closeCustomSelect = (restoreFocus = false) => {
        if (!openCustomSelect) return;
        const { wrapper, trigger, menu } = openCustomSelect;
        wrapper.classList.remove('open');
        menu.classList.remove('open');
        menu.removeAttribute('style');
        // 同步 ARIA:关闭后收起状态、清掉高亮项
        trigger.setAttribute('aria-expanded', 'false');
        trigger.removeAttribute('aria-activedescendant');
        menu.querySelectorAll('.custom-select-option.active').forEach(el => el.classList.remove('active'));
        if (wrapper.isConnected) wrapper.appendChild(menu);
        else menu.remove();
        openCustomSelect = null;
        if (restoreFocus && trigger.isConnected) trigger.focus({ preventScroll: true });
    };

    const positionCustomSelect = () => {
        if (!openCustomSelect) return;
        const { wrapper, trigger, menu } = openCustomSelect;
        const rect = trigger.getBoundingClientRect();
        const viewport = window.visualViewport;
        const leftEdge = (viewport?.offsetLeft || 0) + 8;
        const topEdge = (viewport?.offsetTop || 0) + 8;
        const rightEdge = leftEdge + (viewport?.width || document.documentElement.clientWidth) - 16;
        const bottomEdge = topEdge + (viewport?.height || document.documentElement.clientHeight) - 16;
        if (!wrapper.isConnected || !trigger.getClientRects().length ||
            getComputedStyle(trigger).visibility === 'hidden' ||
            rect.bottom <= topEdge || rect.top >= bottomEdge ||
            rect.right <= leftEdge || rect.left >= rightEdge) {
            closeCustomSelect();
            return;
        }
        const above = Math.max(0, rect.top - topEdge - 8);
        const below = Math.max(0, bottomEdge - rect.bottom - 8);
        const opensUp = above > below;
        const available = opensUp ? above : below;
        if (available < 32) {
            closeCustomSelect();
            return;
        }
        menu.style.maxHeight = `${Math.min(260, available)}px`;
        menu.style.maxWidth = `${rightEdge - leftEdge}px`;
        menu.style.minWidth = `${Math.min(rect.width, rightEdge - leftEdge)}px`;
        menu.style.setProperty('--select-enter-offset', opensUp ? '4px' : '-4px');
        menu.style.left = `${Math.max(leftEdge, Math.min(rect.left, rightEdge - menu.offsetWidth))}px`;
        menu.style.top = `${opensUp ? rect.top - 8 - menu.offsetHeight : rect.bottom + 8}px`;
    };

    document.addEventListener('click', () => closeCustomSelect());
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') closeCustomSelect();
    });
    document.addEventListener('scroll', (event) => {
        if (openCustomSelect && !openCustomSelect.menu.contains(event.target)) closeCustomSelect();
    }, true);
    window.addEventListener('resize', positionCustomSelect);
    window.visualViewport?.addEventListener('resize', positionCustomSelect);
    window.visualViewport?.addEventListener('scroll', positionCustomSelect);

    const getMsg = (key) => {
        const messages = dict[appState.lang] || dict["english_switch"];
        const labelKey = logActionAliases.get(key) || key;
        return Object.prototype.hasOwnProperty.call(messages, labelKey) ? messages[labelKey] : key;
    };

    // 日志详情句式翻译:后端固定英文模板(内嵌路径/数字),按当前语言渲染成用户能懂的话;
    // 当前语言没有句式表时原样返回(其余语言回退英文原文)
    const translateLogDetail = (text) => {
        const s = String(text || '');
        const patterns = (dict[appState.lang] || dict["english_switch"]).log_detail_patterns;
        if (patterns) {
            for (const [pattern, template] of patterns) {
                const m = s.match(pattern);
                if (m) return template.replace(/\{(\d+)\}/g, (_, i) => m[Number(i)] ?? '');
            }
        }
        // 详情是整句且没有占位符时(如 "Engine Initialization Complete"),直接查词条本身;
        // 查不到才原样返回英文原文
        const dictText = getMsg(s);
        return dictText === s ? s : dictText;
    };
    window.translateLogDetail = translateLogDetail;

    // 图标按钮的可访问名在下方初始化,这里先占位,保证切语言时能安全调用
    let refreshIconButtonLabels = () => {};

    let startupOverlayClosed = false;
    const closeStartupOverlay = () => {
        if (startupOverlayClosed) return;
        startupOverlayClosed = true;

        const overlay = document.getElementById('loading_overlay');
        if (overlay && !overlay.classList.contains('fade-out')) {
            overlay.classList.add('fade-out');
        }

        setTimeout(() => {
            document.querySelector('.app-container')?.classList.add('fade-in');
        }, 400);
    };

    const showStartupError = (message) => {
        const overlay = document.getElementById('loading_overlay');
        if (!overlay || startupOverlayClosed) return;

        overlay.classList.add('startup-error');
        overlay.innerHTML = `
            <div class="startup-error-box">
                <h1>PYAS failed to open</h1>
                <p>${escapeHtml(message)}</p>
            </div>`;
    };

    setTimeout(() => {
        if (!startupOverlayClosed) {
            showStartupError("PYAS WebView2 initialization is taking too long. The application will retry automatically.");
        }
    }, 20000);

    const formatMsg = (key, ...args) => {
        let msg = getMsg(key);
        args.forEach((arg, i) => msg = msg.split(`{${i}}`).join(arg));
        return msg;
    };

    const escapeHtml = (unsafe) => {
        if (typeof unsafe !== 'string') return unsafe;
        return unsafe.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    };

    const cols = {
        log: [{key: 'time_str', label: 'col_date', flex: 1.5, defaultDesc: true}, {key: 'level', label: 'col_type', flex: 0.8, isI18n: true}, {key: 'action', label: 'col_func', flex: 1.2, isI18n: true}, {key: 'source', label: 'col_path', flex: 3}],
        process: [{key: 'name', label: 'col_name', flex: 1.5}, {key: 'pid', label: 'col_pid', flex: 0.5}, {key: 'path', label: 'col_path', flex: 3}],
        startup: [{key: 'type', label: 'col_type', flex: 0.5, isI18n: true}, {key: 'name', label: 'col_name', flex: 1.5}, {key: 'status', label: 'col_status', flex: 0.5, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        virus: [{key: 'label', label: 'col_type', flex: 1, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        pathOnly: [{key: 'path', label: 'col_path', flex: 1}],
        shredder: [{key: 'path', label: 'col_path', flex: 1}],
        fileList: [{key: 'time_str', label: 'col_date', flex: 1.5}, {key: 'path', label: 'col_path', flex: 5}],
        junk: [{key: 'path', label: 'col_path', flex: 3}, {key: 'sizeStr', label: 'col_size', flex: 1}],
        popup: [{key: 'mode', label: 'col_status', flex: 0.7, isI18n: true}, {key: 'exe', label: 'col_prog', flex: 1}, {key: 'class', label: 'col_class', flex: 1}, {key: 'title', label: 'col_title', flex: 2}],
        repair: [{key: 'display', label: 'col_repair', flex: 1, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        netmon: [{key: 'name', label: 'col_name', flex: 1.5}, {key: 'pid', label: 'col_pid', flex: 0.5}, {key: 'downStr', label: 'col_down_speed', flex: 1}, {key: 'upStr', label: 'col_up_speed', flex: 1}, {key: 'connCount', label: 'col_conn_count', flex: 0.8}],
        shadowFiles: [{key: 'name', label: 'col_name', flex: 2, isI18n: true}, {key: 'sizeStr', label: '文件大小', flex: 1}, {key: 'mtimeStr', label: '修改时间', flex: 1.2}, {key: 'relPath', label: 'col_path', flex: 3}],
        audit: [{key: 'timeStr', label: 'col_created', flex: 1.3, isI18n: true}, {key: 'levelText', label: 'col_status', flex: 0.8, isI18n: true}, {key: 'actionText', label: 'col_type', flex: 1.2, isI18n: true}, {key: 'detail', label: 'col_detail', flex: 4.2}],
        shadow: [{key: 'drive', label: 'col_name', flex: 0.6, isI18n: true}, {key: 'device', label: 'col_path', flex: 3}, {key: 'createdStr', label: 'col_created', flex: 1.3}],
        release: [{key: 'kind', label: 'col_type', flex: 1, isI18n: true}, {key: 'action', label: 'col_func', flex: 1.2, isI18n: true}, {key: 'source', label: 'col_path', flex: 3}, {key: 'hash', label: 'col_hash', flex: 1.3}, {key: 'status', label: 'col_status', flex: 0.9}, {key: 'hits', label: 'col_hits', flex: 0.55}, {key: 'createdStr', label: 'col_created', flex: 1.15}]
    };

    const formatReleaseTime = (epoch) => {
        const stamp = Number(epoch || 0);
        if (!(stamp > 0)) return '-';
        const date = new Date(stamp * 1000);
        const pad = value => String(value).padStart(2, '0');
        return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
    };

    const buildReleaseRows = (data) => {
        const rows = [];
        (data.permanent || []).forEach(item => rows.push({
            kind: 'release_kind_permanent', action: item.action || '',
            source: item.source || '-', hash: item.sha256 || '-',
            status: '-', hits: String(item.hits || 0),
            created: Number(item.created || 0), createdStr: formatReleaseTime(item.created),
            value: 'p:' + (item.key || ''),
        }));
        (data.suppress || []).forEach(item => rows.push({
            kind: 'release_kind_suppress', action: item.action || '',
            source: item.source || '-', hash: item.sha256 || '-',
            status: formatMsg('release_days_left', String(item.days_left || 0)),
            hits: String(item.hits || 0),
            created: Number(item.created || 0), createdStr: formatReleaseTime(item.created),
            value: 's:' + (item.id || ''),
        }));
        return rows;
    };

    const buildCustomSelectElement = (select) => {
        select.style.display = 'none';
        const wrapper = document.createElement('div');
        wrapper.className = 'custom-select-wrapper';
        // 每个下拉有唯一 id,供 aria-controls / aria-activedescendant 关联
        const menuId = `custom-select-menu-${++customSelectSeq}`;
        
        const selectedOpt = select.options[select.selectedIndex];
        const triggerKey = selectedOpt ? selectedOpt.getAttribute('data-i18n') : '';
        const triggerTextContent = selectedOpt ? getMsg(triggerKey || selectedOpt.textContent) : '';

        const triggerHTML = `
            <div class="custom-select-trigger">
                <span class="custom-select-text" ${triggerKey ? `data-i18n="${triggerKey}"` : ''}>${triggerTextContent}</span>
                <div class="custom-select-icon"><svg aria-hidden="true" focusable="false"><use href="#i-chevron-down"/></svg></div>
            </div>`;
        wrapper.innerHTML = triggerHTML;
        
        const optionsContainer = document.createElement('ul');
        optionsContainer.className = 'custom-select-options';

        const phantom = document.createElement('div');
        phantom.className = 'custom-select-phantom';
        phantom.setAttribute('aria-hidden', 'true');
        
        Array.from(select.options).forEach(option => {
            if (option.disabled) return;
            const optKey = option.getAttribute('data-i18n');
            const optText = optKey ? getMsg(optKey) : option.textContent;
            
            const li = document.createElement('li');
            li.className = `custom-select-option ${option.selected ? 'selected' : ''}`;
            li.textContent = optText;
            li.dataset.value = option.value;
            li.id = `${menuId}-opt-${optionsContainer.children.length}`;
            li.setAttribute('role', 'option');
            li.setAttribute('aria-selected', option.selected ? 'true' : 'false');
            if (optKey) li.setAttribute('data-i18n', optKey);
            
            li.addEventListener('click', (e) => {
                e.stopPropagation();
                select.value = option.value;
                const triggerText = wrapper.querySelector('.custom-select-text');
                triggerText.textContent = li.textContent;
                if (optKey) triggerText.setAttribute('data-i18n', optKey);
                
                closeCustomSelect();
                optionsContainer.querySelectorAll('.custom-select-option').forEach(el => {
                    el.classList.remove('selected');
                    el.setAttribute('aria-selected', 'false');
                });
                li.classList.add('selected');
                li.setAttribute('aria-selected', 'true');
                select.dispatchEvent(new Event('change'));
            });
            optionsContainer.appendChild(li);

            const phantomSpan = document.createElement('span');
            phantomSpan.textContent = optText;
            if (optKey) phantomSpan.setAttribute('data-i18n', optKey);
            phantom.appendChild(phantomSpan);
        });
        
        wrapper.appendChild(phantom);
        wrapper.appendChild(optionsContainer);
        select.parentNode.insertBefore(wrapper, select.nextSibling);
        
        const trigger = wrapper.querySelector('.custom-select-trigger');
        // 组合框语义:可聚焦 + 完整 ARIA;可访问名优先取所在行的标题(值由选项本身传达)
        const rowLabel = select.closest('.list-item')?.querySelector('.item-info h2')?.textContent?.trim();
        trigger.tabIndex = 0;
        trigger.setAttribute('role', 'combobox');
        trigger.setAttribute('aria-haspopup', 'listbox');
        trigger.setAttribute('aria-expanded', 'false');
        trigger.setAttribute('aria-controls', menuId);
        trigger.setAttribute('aria-label', rowLabel || triggerTextContent || 'Select');
        optionsContainer.id = menuId;
        optionsContainer.setAttribute('role', 'listbox');
        optionsContainer.setAttribute('tabindex', '-1');

        const optionItems = () => [...optionsContainer.querySelectorAll('.custom-select-option')];
        const activeIndex = () => {
            const items = optionItems();
            const current = items.findIndex(el => el.classList.contains('active'));
            if (current >= 0) return current;
            const selected = items.findIndex(el => el.classList.contains('selected'));
            return selected >= 0 ? selected : 0;
        };
        const setActive = (index) => {
            const items = optionItems();
            if (!items.length) return;
            const bounded = Math.max(0, Math.min(items.length - 1, index));
            items.forEach((el, i) => el.classList.toggle('active', i === bounded));
            trigger.setAttribute('aria-activedescendant', items[bounded].id);
            items[bounded].scrollIntoView({ block: 'nearest' });
        };
        const openMenu = () => {
            if (select.disabled || wrapper.classList.contains('open')) return;
            wrapper.classList.add('open');
            document.body.appendChild(optionsContainer);
            optionsContainer.classList.add('open');
            openCustomSelect = { wrapper, trigger, menu: optionsContainer };
            trigger.setAttribute('aria-expanded', 'true');
            positionCustomSelect();
        };
        trigger.addEventListener('click', (e) => {
            e.stopPropagation();
            const isOpen = wrapper.classList.contains('open');
            closeCustomSelect();
            if (!isOpen) openMenu();
        });
        trigger.addEventListener('keydown', (event) => {
            const isOpen = wrapper.classList.contains('open');
            const items = optionItems();
            switch (event.key) {
                case 'ArrowDown':
                case 'ArrowUp':
                    event.preventDefault();
                    if (!isOpen) { openMenu(); setActive(event.key === 'ArrowDown' ? 0 : items.length - 1); }
                    else setActive(activeIndex() + (event.key === 'ArrowDown' ? 1 : -1));
                    break;
                case 'Home':
                case 'End':
                    if (!isOpen) return;
                    event.preventDefault();
                    setActive(event.key === 'Home' ? 0 : items.length - 1);
                    break;
                case 'Enter':
                case ' ':
                    event.preventDefault();
                    if (isOpen) items[activeIndex()]?.click();
                    else openMenu();
                    break;
                case 'Escape':
                    if (!isOpen) return;
                    event.preventDefault();
                    event.stopPropagation();
                    closeCustomSelect(true);
                    break;
                case 'Tab':
                    if (isOpen) closeCustomSelect();
                    break;
                default:
                    // 首字母跳转:从当前高亮项之后开始,循环查找
                    if (isOpen && event.key.length === 1) {
                        const key = event.key.toLowerCase();
                        const start = activeIndex();
                        for (let step = 1; step <= items.length; step += 1) {
                            const idx = (start + step) % items.length;
                            if ((items[idx].textContent || '').trim().toLowerCase().startsWith(key)) {
                                event.preventDefault();
                                setActive(idx);
                                break;
                            }
                        }
                    }
            }
        });
    };

    const updateCustomSelectUI = (selectId, val) => {
        const select = document.getElementById(selectId);
        if (!select) return;
        select.value = val;
        const wrapper = select.nextElementSibling;
        if (openCustomSelect?.wrapper === wrapper) closeCustomSelect();
        if (wrapper && wrapper.classList.contains('custom-select-wrapper')) {
            const triggerText = wrapper.querySelector('.custom-select-text');
            const selectedOpt = select.options[select.selectedIndex];
            if (selectedOpt) {
                const optKey = selectedOpt.getAttribute('data-i18n');
                triggerText.textContent = optKey ? getMsg(optKey) : selectedOpt.textContent;
                if (optKey) triggerText.setAttribute('data-i18n', optKey);
            }
            wrapper.querySelectorAll('.custom-select-option').forEach(el => {
                el.classList.toggle('selected', el.dataset.value === val);
            });
        }
    };

    const translateText = (lang) => {
        appState.lang = lang;
        document.querySelectorAll("[data-i18n]").forEach(el => {
            const key = el.getAttribute('data-i18n');
            if (key) el.textContent = getMsg(key);
        });
        document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
            const key = el.getAttribute('data-i18n-placeholder');
            if (key) el.setAttribute('placeholder', getMsg(key));
        });
        document.querySelectorAll('.manage-widget, .virus-widget').forEach(widget => {
            if (widget.buildHeader) widget.buildHeader();
            if (widget.renderData) widget.renderData();
        });
        document.documentElement.lang = langMap[lang] || "en";
        const decisionTitle = document.getElementById('clear_alert_rules_title');
        const decisionDescription = document.getElementById('clear_alert_rules_desc');
        if (decisionTitle) decisionTitle.textContent = /^zh/.test(document.documentElement.lang) ? '清除已记住的告警决定' : 'Clear remembered alert decisions';
        if (decisionDescription) decisionDescription.textContent = /^zh/.test(document.documentElement.lang) ? '撤销永久允许及短期重复决定规则（重复窗口随确认次数延长，最长 1 小时）；保留普通白名单' : 'Revoke permanent and short-lived alert rules; keep the regular whitelist';

        const progressText = document.getElementById('progress_text');
        if (progressText && progressText.dataset.dynamicMsg) {
            try {
                const msgs = JSON.parse(progressText.dataset.dynamicMsg);
                if (msgs[lang]) progressText.textContent = msgs[lang];
            } catch (e) {}
        }
        renderMenuStatus();
        refreshAiTokenUsage();
        refreshIconButtonLabels();
        // 首页总述不是固定文案(跟着防护灯走),translateText 刚把它重置成了默认值,这里重算
        if (appState.configCache) updateProtectionLights(appState.configCache);
    };

    const applyTheme = (theme) => {
        // 单一入口:主题解析/变量注入统一交给 PyasTheme,避免与 theme.js 双份维护
        appState.theme = theme;
        window.PyasTheme.apply(theme);
    };

    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        if (appState.theme === "system_switch") applyTheme("system_switch");
    });

    const renderDataGrid = (containerSelector, dataList, columns, valKey, defaultChecked = false) => {
        const widget = document.querySelector(`${containerSelector} .manage-widget`) || document.querySelector(`${containerSelector} .virus-widget`);
        const listUl = document.querySelector(`${containerSelector} .manage-list`) || document.querySelector(`${containerSelector} .virus-list`);
        const searchInput = document.querySelector(`${containerSelector} .search-box input`);
        if (!widget || !listUl) return;

        const isInit = !widget.gridState;
        if (isInit) {
            const containerWidth = widget.clientWidth || 800;
            const availableWidth = Math.max(containerWidth - 60 - (columns.length * 16), 400); 
            const totalFlex = columns.reduce((sum, c) => sum + (c.flex || 1), 0);
            
            widget.gridState = {
                sortKey: columns[0]?.key || '', sortAsc: !(columns[0] && columns[0].defaultDesc), filterText: "",
                colWidths: columns.map(c => Math.max(((c.flex || 1) / totalFlex) * availableWidth, 60)),
                checkedSet: new Set()
            };
            
            widget.gridState.colWidths.forEach((w, idx) => widget.style.setProperty(`--col-${idx}`, `${w}px`));
            const header = document.createElement('div');
            header.className = 'manage-list-header';
            widget.insertBefore(header, widget.firstChild);

            widget.buildHeader = () => {
                const headerColsHtml = columns.map((col, idx) => `
                    <div class="col-header" data-key="${col.key}" data-idx="${idx}" style="width: var(--col-${idx}); flex: 0 0 auto;">
                        <span class="header-text" data-i18n="${col.label}">${getMsg(col.label)}</span>
                        <span class="sort-icon">${widget.gridState.sortKey === col.key ? (widget.gridState.sortAsc ? '▲' : '▼') : ''}</span>
                        <div class="col-resizer"></div>
                    </div>`).join('');

                header.innerHTML = `<input type="checkbox" class="select-all-cb" title="${getMsg('btn_select_all')}"><div class="header-cols-container">${headerColsHtml}</div>`;

                header.querySelectorAll('.col-header').forEach(el => {
                    el.addEventListener('click', () => {
                        const key = el.dataset.key;
                        widget.gridState.sortAsc = widget.gridState.sortKey === key ? !widget.gridState.sortAsc : true;
                        widget.gridState.sortKey = key;
                        widget.buildHeader(); 
                        widget.renderData(widget.gridState.filterText, false); 
                    });
                });

                header.querySelectorAll('.col-resizer').forEach(resizer => {
                    resizer.addEventListener('mousedown', (e) => {
                        e.stopPropagation();
                        const idx = parseInt(resizer.parentElement.dataset.idx);
                        const startX = e.clientX;
                        const startWidth = widget.gridState.colWidths[idx];

                        const onMouseMove = (me) => {
                            const newWidth = Math.max(startWidth + (me.clientX - startX), 40);
                            widget.gridState.colWidths[idx] = newWidth;
                            widget.style.setProperty(`--col-${idx}`, `${newWidth}px`);
                        };
                        const onMouseUp = () => {
                            document.body.classList.remove('resizing-active');
                            document.removeEventListener('mousemove', onMouseMove);
                            document.removeEventListener('mouseup', onMouseUp);
                        };
                        document.body.classList.add('resizing-active');
                        document.addEventListener('mousemove', onMouseMove);
                        document.addEventListener('mouseup', onMouseUp);
                    });
                    resizer.addEventListener('click', (e) => e.stopPropagation());
                });

                const selectAllCb = header.querySelector('.select-all-cb');
                if (selectAllCb) {
                    selectAllCb.addEventListener('change', (e) => {
                        const isChecked = e.target.checked;
                        listUl.querySelectorAll('.manage-list-item input[type="checkbox"]').forEach(cb => cb.checked = isChecked);
                        (widget.gridState.lastDisplayData || []).forEach(item => {
                            const valStr = String(item[valKey]);
                            isChecked ? widget.gridState.checkedSet.add(valStr) : widget.gridState.checkedSet.delete(valStr);
                            if (containerSelector === '#scan_window') appState.virusMap.set(valStr, isChecked);
                        });
                        if (containerSelector === '#scan_window') checkVirusListEmpty();
                    });
                }
            };
            widget.buildHeader();

            listUl.addEventListener('click', (e) => {
                const li = e.target.closest('.manage-list-item');
                if (!li) return;
                const cb = li.querySelector('input[type="checkbox"]');
                if (e.target.tagName !== 'INPUT') cb.checked = !cb.checked;
                
                cb.checked ? widget.gridState.checkedSet.add(cb.value) : widget.gridState.checkedSet.delete(cb.value);
                if (containerSelector === '#scan_window') {
                    appState.virusMap.set(cb.value, cb.checked);
                    checkVirusListEmpty();
                }
                if (widget.updateSelectAllState) widget.updateSelectAllState();
            });

            if (searchInput) searchInput.addEventListener('input', (e) => widget.renderData(e.target.value, false));
        }

        const state = widget.gridState;
        widget.renderData = (filterText = state.filterText, resetDataCheck = false) => {
            state.filterText = filterText;
            if (resetDataCheck) {
                state.checkedSet.clear();
                if (defaultChecked) dataList.forEach(item => state.checkedSet.add(String(item[valKey])));
            } else {
                const validKeys = new Set(dataList.map(item => String(item[valKey])));
                for (const val of state.checkedSet) if (!validKeys.has(val)) state.checkedSet.delete(val);
                if (state.checkedSet.size === 0 && defaultChecked && dataList.length > 0) {
                    if (!listUl.querySelector('input[type="checkbox"]:checked')) {
                        dataList.forEach(item => state.checkedSet.add(String(item[valKey])));
                    }
                }
            }

            const header = widget.querySelector('.manage-list-header');
            const selectAllCb = header ? header.querySelector('.select-all-cb') : null;
            if (selectAllCb) selectAllCb.disabled = dataList.length === 0;

            const ft = filterText.toLowerCase();
            let displayData = dataList.filter(item => !filterText || columns.some(col => {
                const rawVal = String(item[col.key] || '');
                if (rawVal.toLowerCase().includes(ft)) return true;
                if (col.isI18n) {
                    const transVal = getMsg(rawVal);
                    if (transVal && transVal.toLowerCase().includes(ft)) return true;
                }
                return false;
            }));

            displayData.sort((a, b) => {
                const valA = a[state.sortKey] ?? '', valB = b[state.sortKey] ?? '';
                
                const rawKeyMap = { 'sizeStr': 'size', 'downStr': 'down', 'upStr': 'up', 'createdStr': 'created' };
                if (rawKeyMap[state.sortKey] && rawKeyMap[state.sortKey] in a && rawKeyMap[state.sortKey] in b) {
                    const rawKey = rawKeyMap[state.sortKey];
                    return state.sortAsc ? a[rawKey] - b[rawKey] : b[rawKey] - a[rawKey];
                }

                const numA = parseFloat(valA), numB = parseFloat(valB);
                if (!isNaN(numA) && !isNaN(numB) && String(valA).trim() !== '' && String(valB).trim() !== '') return state.sortAsc ? numA - numB : numB - numA;
                return state.sortAsc ? String(valA).localeCompare(String(valB)) : String(valB).localeCompare(String(valA));
            });

            widget.gridState.lastDisplayData = displayData;
            widget.updateSelectAllState = () => {
                if (!selectAllCb) return;
                const cData = widget.gridState.lastDisplayData || [];
                if (cData.length === 0) { selectAllCb.checked = false; selectAllCb.indeterminate = false; return; }
                const checkedCount = cData.filter(item => containerSelector === '#scan_window' ? appState.virusMap.get(String(item[valKey])) : widget.gridState.checkedSet.has(String(item[valKey]))).length;
                selectAllCb.checked = (checkedCount > 0 && checkedCount === cData.length);
                selectAllCb.indeterminate = (checkedCount > 0 && checkedCount < cData.length);
            };

            const MAX_ITEMS = 1000;
            const limitData = displayData.slice(0, MAX_ITEMS);
            
            let htmlContent = limitData.map(item => {
                const itemValStr = String(item[valKey]);
                let isChecked = containerSelector === '#scan_window' ? (appState.virusMap.get(itemValStr) ?? true) : state.checkedSet.has(itemValStr);
                if (containerSelector === '#scan_window') appState.virusMap.set(itemValStr, isChecked);
                
                const rowColsHtml = columns.map((col, idx) => {
                    const rawVal = String(item[col.key] || '');
                    let valStr = col.isI18n ? getMsg(rawVal) : rawVal;
                    if (rawVal === '未知路徑' || rawVal === 'path_unknown') valStr = getMsg('path_unknown');

                    // 时间列:去掉方括号,单独一档等宽数字样式(方括号是数据里的噪声,不是信息)
                    const isDate = col.key === 'time_str';
                    if (isDate) valStr = valStr.replace(/^\[|\]$/g, '');

                    const cls = isDate ? 'row-col row-col--date' : 'row-col';

                    return `<div class="${cls}" style="width: var(--col-${idx}); flex: 0 0 auto;" title="${escapeHtml(valStr)}">${escapeHtml(valStr)}</div>`;
                }).join('');

                const rowAttrs = [
                    item.level ? `data-level="${escapeHtml(String(item.level))}"` : '',
                    item.action ? `data-action="${escapeHtml(String(item.action))}"` : '',
                    (item.pid !== undefined && item.pid !== null && item.pid !== '') ? `data-pid="${escapeHtml(String(item.pid))}"` : ''
                ].filter(Boolean).join(' ');

                return `<li class="manage-list-item" ${rowAttrs}><input type="checkbox" value="${escapeHtml(itemValStr)}" ${isChecked ? 'checked' : ''} data-path="${escapeHtml(item.path || '')}" data-created="${escapeHtml(item.created || '')}"><div class="manage-list-item-content">${rowColsHtml}</div></li>`;
            }).join('');

            if (displayData.length > MAX_ITEMS) {
                htmlContent += `<li class="manage-list-item" style="pointer-events: none; justify-content: center;"><div style="color: var(--text-secondary); padding: 10px;">${escapeHtml(formatMsg("msg_too_many", MAX_ITEMS))}</div></li>`;
            }

            const scrollContainer = listUl.parentElement;
            const scrollTop = scrollContainer ? scrollContainer.scrollTop : 0;
            listUl.innerHTML = htmlContent;
            if (scrollContainer) scrollContainer.scrollTop = scrollTop;
            widget.updateSelectAllState();
        };
        widget.renderData(state.filterText, isInit);
    };

    const getCheckedValues = (selector) => {
        if (selector === '#log_export_window') {
            const widget = document.querySelector(`${selector} .manage-widget`);
            if (widget?.gridState) return Array.from(widget.gridState.checkedSet);
        }
        return Array.from(document.querySelectorAll(`${selector} .manage-list-item input[type="checkbox"]:checked`)).map(cb => cb.value);
    };
    const formatSize = (bytes) => {
        if (bytes === 0) return '0 B';
        const k = 1024, sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
        const i = Math.min(sizes.length - 1, Math.max(0, Math.floor(Math.log(bytes) / Math.log(k))));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    };

    const formatTrafficRate = (bytes) =>
        Number.isFinite(bytes) && bytes >= 0 ? `${formatSize(bytes)}/s` : '—';

    const rebuildCustomSelect = (selectId) => {
        const select = document.getElementById(selectId);
        if (!select) return;
        if (openCustomSelect?.wrapper === select.nextElementSibling) closeCustomSelect();
        let sibling = select.nextElementSibling;
        while (sibling && sibling.classList.contains('custom-select-wrapper')) {
            const toRemove = sibling;
            sibling = sibling.nextElementSibling;
            toRemove.remove();
        }
        buildCustomSelectElement(select);
    };

    const changeScanSelectMode = (mode) => {
        const actionMode = mode === 'action';
        document.getElementById('scan_mode_group')?.classList.toggle('hidden', actionMode);
        document.getElementById('scan_action_group')?.classList.toggle('hidden', !actionMode);
    };
    // 扫描进行中两组都藏起来,只留停止按钮
    const setScanGroupsVisible = (visible) => {
        document.getElementById('scan_mode_group')?.classList.toggle('hidden', !visible);
        document.getElementById('scan_action_group')?.classList.toggle('hidden', !visible);
    };

    // 扫描结果为空时盖一层占位(图标 + 说明 + 直接开扫),有结果就收起来。
    // 网格是通用组件,空数据时只剩表头,第一眼像坏了。
    const syncScanEmpty = () => {
        const empty = document.getElementById('scan_empty');

        if (!empty) return;

        empty.style.display = appState.virusResults.length ? 'none' : 'flex';

        // 表头是 sticky 且 z-index 高于占位层,空态时直接把它藏掉更像"还没开始"
        const widget = document.querySelector('#scan_window .virus-widget');
        if (widget) widget.classList.toggle('is-empty', appState.virusResults.length === 0);
    };

    const checkVirusListEmpty = () => {
        syncScanEmpty();
        if (appState.virusResults.length === 0) {
            appState.virusMap.clear();
            changeScanSelectMode('scan');
            const title = document.querySelector('#scan_window .section-title');
            const text = document.getElementById('progress_text');
            if (title) { 
                title.setAttribute('data-i18n', 'scan_virus'); 
                title.textContent = getMsg('scan_virus'); 
            }
            if (text) {
                text.setAttribute('data-i18n', 'scan_virus_desc');
                text.removeAttribute('data-dynamic-msg');
                text.textContent = getMsg('scan_virus_desc');
            }
        }
    };

    const triggerScan = (method) => {
        if (!window.pywebview) return;
        appState.scanning = true;
        appState.virusMap.clear();
        appState.virusResults = [];
        syncScanEmpty();
        renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', true);
        setScanGroupsVisible(false);
        const stopBtn = document.getElementById('stop_btn');
        if (stopBtn) {
            stopBtn.classList.remove('hidden');
            stopBtn.disabled = false;
            delete stopBtn.dataset.stopping;
        }

        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'status_scanning'); title.textContent = getMsg('status_scanning'); }
        if (text) { text.setAttribute('data-i18n', 'msg_init'); text.removeAttribute('data-dynamic-msg'); text.textContent = getMsg('msg_init'); }
        window.pywebview.api.trigger_scan(method);
    };

    // 空态里的「智能扫描」直接走同一条开扫路径
    document.getElementById('scan_empty_btn')?.addEventListener('click', () => triggerScan('smart'));
    const requireCheckedItems = (selectId, count) => {
        if (count > 0) return true;
        updateCustomSelectUI(selectId, 'none');
        window.pywebview?.api.show_alert(getMsg('title_prompt'), getMsg('msg_select_items_first'), 'info');
        return false;
    };

    const handleVirusActions = async (action) => {
        if (!window.pywebview) return;
        const paths = Array.from(appState.virusMap.entries()).filter(([_, checked]) => checked).map(([p]) => p);
        if (!requireCheckedItems('scan_method_select', paths.length)) return;

        const actionGroup = document.getElementById('scan_action_group');
        actionGroup?.querySelectorAll('button').forEach(b => { b.disabled = true; });

        const finalize = () => {
            actionGroup?.querySelectorAll('button').forEach(b => { b.disabled = false; });
            checkVirusListEmpty();
        };

        const removeItems = (removedPaths) => {
            const removedSet = new Set(removedPaths);
            removedPaths.forEach(p => appState.virusMap.delete(p));
            appState.virusResults = appState.virusResults.filter(r => !removedSet.has(r.path));
            renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', false);
        };

        try {
            if (action === 'delete') {
                removeItems(await window.pywebview.api.solve_scan(paths));
            } else if (action === 'ignore') {
                await window.pywebview.api.remove_virus_result(paths);
                removeItems(paths);
            } else if (action === 'quarantine' || action === 'whitelist') {
                const listKey = action === 'quarantine' ? 'quarantine' : 'white_list';
                await window.pywebview.api.manage_named_list(listKey, paths, 'add');
                await window.pywebview.api.remove_virus_result(paths);
                removeItems(paths);
            }
        } catch (error) {
            console.error('Scan result action failed:', error);
        } finally {
            finalize();
        }
    };

    const fetchProcs = () => {
        if (!appState.taskmgrActive || !window.pywebview) return;
        const widget = document.querySelector('#taskmgr_window .manage-widget');
        const blockFetch = (widget && widget.gridState?.checkedSet.size > 0) || document.querySelector('.custom-context-menu.show') || document.body.classList.contains('resizing-active');
        
        if (!blockFetch) {
            window.pywebview.api.get_process_list().then(procs => {
                const mapped = procs.map(p => ({ name: p.name, pid: p.pid, created: p.created, path: (p.path && p.path !== "None" && p.path !== "Unknown") ? p.path : "path_unknown" }));
                renderDataGrid('#taskmgr_window', mapped, cols.process, 'pid', false);
                if (appState.taskmgrActive) appState.taskmgrTimer = setTimeout(fetchProcs, 1000);
            }).catch(() => { if (appState.taskmgrActive) appState.taskmgrTimer = setTimeout(fetchProcs, 1000); });
        } else {
            if (appState.taskmgrActive) appState.taskmgrTimer = setTimeout(fetchProcs, 1000);
        }
    };
    
    const fetchNetmon = () => {
        if (!appState.netmonActive || !window.pywebview) return;
        const widget = document.querySelector('#netmon_window .manage-widget');
        const blockFetch = (widget && widget.gridState?.checkedSet.size > 0) || document.querySelector('.custom-context-menu.show') || document.body.classList.contains('resizing-active');
        
        if (!blockFetch) {
            window.pywebview.api.get_traffic_list().then(list => {
                const mapped = list.map(item => ({
                    name: item.name,
                    pid: item.pid,
                    created: item.created,
                    downStr: formatTrafficRate(item.down),
                    down: item.down,
                    upStr: formatTrafficRate(item.up),
                    up: item.up,
                    connCount: item.conn,
                    path: (item.path && item.path !== "None" && item.path !== "Unknown") ? item.path : "path_unknown"
                }));
                renderDataGrid('#netmon_window', mapped, cols.netmon, 'pid', false);
                if (appState.netmonActive) appState.netmonTimer = setTimeout(fetchNetmon, 1000);
            }).catch(() => { if (appState.netmonActive) appState.netmonTimer = setTimeout(fetchNetmon, 1000); });
        } else {
            if (appState.netmonActive) appState.netmonTimer = setTimeout(fetchNetmon, 1000);
        }
    };

    const fetchStartup = () => {
        if (!window.pywebview) return;
        const listUl = document.querySelector('#startup_window .manage-list');
        if (listUl && !listUl.children.length) {
            listUl.innerHTML = `<li class="manage-list-item" style="pointer-events: none; justify-content: center; height: 100%; border: none;"><div style="color: var(--text-secondary); padding: 40px; font-size: 15px;">${getMsg('msg_init')}</div></li>`;
        }
        return window.pywebview.api.get_startup_list().then(items => {
            const mapped = items.map(item => ({ id: item.id, type: item.type, name: item.name, status: item.status === 'enabled' ? 'status_enabled' : 'status_disabled', path: item.path || 'path_unknown' }));
            renderDataGrid('#startup_window', mapped, cols.startup, 'id', false);
        }).catch(error => console.error('Could not refresh startup items:', error));
    };

    const fetchJunk = () => {
        if (!window.pywebview) return;
        const widget = document.querySelector('#junk_window .manage-widget');
        if (widget?.gridState) widget.gridState.checkedSet.clear();
        const listUl = document.querySelector('#junk_window .manage-list');
        if (listUl && !listUl.children.length) {
            listUl.innerHTML = `<li class="manage-list-item" style="pointer-events: none; justify-content: center; height: 100%; border: none;"><div style="color: var(--text-secondary); padding: 40px; font-size: 15px;">${getMsg('msg_init')}</div></li>`;
        }
        window.pywebview.api.scan_system_junk().then(list => {
            appState.junkList = list.map(item => ({ path: item.path, sizeStr: formatSize(item.size), size: item.size }));
            renderDataGrid('#junk_window', appState.junkList, cols.junk, 'path', true);
        });
    };

    const fetchRepair = () => {
        if (!window.pywebview) return;
        const listUl = document.querySelector('#repair_window .manage-list');
        if (listUl && !listUl.children.length) {
            listUl.innerHTML = `<li class="manage-list-item" style="pointer-events: none; justify-content: center; height: 100%; border: none;"><div style="color: var(--text-secondary); padding: 40px; font-size: 15px;">${getMsg('msg_init')}</div></li>`;
        }
        return window.pywebview.api.scan_system_repair().then(list => renderDataGrid('#repair_window', list, cols.repair, 'id', true));
    };

    const refreshConfigLists = () => {
        if (!window.pywebview) return;
        window.pywebview.api.get_config().then(cfg => {
            const formatTime = (ts) => {
                if (!ts) return '-';
                const d = new Date(ts * 1000);
                const pad = n => n.toString().padStart(2, '0');
                return `[${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}]`;
            };
            const mapList = (arr) => (arr || []).map(i => ({
                path: i.file || (typeof i === 'string' ? i : ''),
                time_str: formatTime(i.time)
            }));
            renderDataGrid('#whitelist_window', mapList(cfg.white_list), cols.fileList, 'path');
            renderDataGrid('#quarantine_window', mapList(cfg.quarantine), cols.fileList, 'path');
            renderDataGrid('#custom_protect_window', mapList(cfg.custom_rule), cols.fileList, 'path');
            const popupRules = (cfg.block_list || []).map((item, index) => ({ mode: item.schema_version === 2 ? (item.match_mode === 'title' ? 'popup_fallback' : 'popup_adaptive') : 'popup_fallback', exe: item.exe || '*', class: item.class || '*', title: item.title || '*', value: item.id || `legacy:${index}` }));
            renderDataGrid('#popup_window', popupRules, cols.popup, 'value');
        });
    };

    const switchPage = (targetId) => {
        if (targetId === 'ai_window') loadAiPageData?.();
        const oldActive = document.querySelector('.page.active');
        if (oldActive && oldActive.id !== targetId) {
            if (oldActive.id === 'junk_window') {
                appState.junkList = [];
                renderDataGrid('#junk_window', [], cols.junk, 'path', true);
                const input = document.querySelector('#junk_window .search-box input');
                if (input) input.value = '';
            } else if (oldActive.id === 'repair_window') {
                renderDataGrid('#repair_window', [], cols.repair, 'id', true);
            }
        }

        closeCustomSelect();
        document.querySelectorAll('.page, .nav-btn').forEach(el => el.classList.remove('active'));
        document.getElementById(targetId)?.classList.add('active');
        document.querySelector(`aside .nav-btn[data-target="${targetId}"]`)?.classList.add('active');
        
        appState.taskmgrActive = targetId === 'taskmgr_window';
        if (appState.taskmgrActive) fetchProcs();
        else if (appState.taskmgrTimer) { clearTimeout(appState.taskmgrTimer); appState.taskmgrTimer = null; }

        appState.netmonActive = targetId === 'netmon_window';
        if (appState.netmonActive) fetchNetmon();
        else if (appState.netmonTimer) { clearTimeout(appState.netmonTimer); appState.netmonTimer = null; }

        if (targetId === 'startup_window') fetchStartup();
        if (targetId === 'junk_window') fetchJunk();
        if (targetId === 'shredder_window') refreshShredder();
        if (targetId === 'repair_window') fetchRepair();

        if (['whitelist_window', 'quarantine_window', 'popup_window', 'custom_protect_window'].includes(targetId)) refreshConfigLists();

    // 卷影备份:卷条目列表 ⇄ 文件浏览双模式
    const shadowState = { mode: 'snapshots', drive: '', rel: '\\' };
    const fmtShadowSize = (n) => {
        if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
        if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
        if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
        return String(n) + ' B';
    };
    const fmtShadowTime = (epoch) => {
        const d = new Date(epoch * 1000);
        const pad = v => String(v).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    };
    // vssadmin 的 "20.4 GB"/"339 MB" → 字节数(占空比计算用)
    const parseShadowSize = (text) => {
        const m = String(text || '').match(/([\d.,]+)\s*([KMGTP]?B)/i);
        if (!m) return NaN;
        const unit = { B: 1, KB: 1024, MB: 1048576, GB: 1073741824, TB: 1099511627776, PB: 1125899906842624 };
        return parseFloat(m[1].replace(',', '.')) * (unit[m[2].toUpperCase()] || 1);
    };
    const shadowEl = (id) => document.getElementById(id);
    const applyShadowMode = () => {
        const files = shadowState.mode === 'files';
        shadowEl('shadow_path_bar')?.classList.toggle('hidden', !files);
        shadowEl('shadow_files_footer')?.classList.toggle('hidden', !files);
        shadowEl('shadow_files_widget')?.classList.toggle('hidden', !files);
        shadowEl('shadow_storage')?.classList.toggle('hidden', files);
        shadowEl('shadow_hint')?.classList.toggle('hidden', files);
    };
    const renderShadowVolumes = (snaps, storage, storageError) => {
        const box = shadowEl('shadow_storage');
        if (!box) return;
        const byDrive = {};
        (snaps || []).forEach(s => { byDrive[String(s.drive).toUpperCase()] = s; });
        (storage || []).forEach(r => {
            const key = String(r.drive).toUpperCase();
            byDrive[key] = { ...(byDrive[key] || {}), used: r.used, max: r.max };
        });
        const capacityUnavailable = storageError === 'elevated_required' || storageError === 'query_failed';
        const drives = Object.keys(byDrive).sort();
        box.innerHTML = (capacityUnavailable
            ? `<div class="shadow-storage-error">${getMsg(storageError === 'elevated_required' ? 'shadow_need_admin' : 'shadow_query_failed')}</div>`
            : '')
            + drives.map((drive) => {
            const info = byDrive[drive] || {};
            const used = info.used || '-';
            const max = info.max || '-';
            const usedB = parseShadowSize(used);
            const maxB = parseShadowSize(max);
            const percent = (isFinite(usedB) && isFinite(maxB) && maxB > 0)
                ? Math.min(100, (usedB / maxB) * 100) : null;
            const created = info.createdStr && info.createdStr !== '-' ? info.createdStr : '';
            const device = info.device && info.device !== '-' ? String(info.device) : '';
            const versions = Number(info.versions || 0);
            const versionsText = versions > 0
                ? getMsg('shadow_versions').replace('{n}', String(versions)) : '';
            return `<div class="shadow-volume-row" data-drive="${drive}">`
                + `<div class="shadow-volume-head">`
                + `<span class="shadow-storage-drive">${drive}</span>`
                + (created ? `<span class="shadow-volume-created" title="${getMsg('col_created')}">${created}</span>` : '')
                + (versionsText ? `<span class="shadow-volume-created">${versionsText}</span>` : '')
                + (capacityUnavailable ? '' : `<span class="shadow-volume-size">${getMsg('shadow_used')} ${used} / ${getMsg('shadow_limit')} ${max}</span>`)
                + `<span class="spacer"></span>`
                + `<button type="button" class="action-btn modern-btn" data-act="browse" data-i18n="shadow_act_open">${getMsg('shadow_act_open')}</button>`
                + `<button type="button" class="action-btn modern-btn danger-btn" data-act="delete" data-i18n="shadow_act_delete">${getMsg('shadow_act_delete')}</button>`
                + `</div>`
                + `<div class="shadow-volume-bar${percent === null ? ' unknown' : ''}">`
                + (percent === null ? '' : `<div class="shadow-volume-bar-fill" style="width:${percent.toFixed(1)}%"></div>`)
                + `</div>`
                + (device ? `<div class="shadow-volume-device">${device}</div>` : '')
                + `</div>`;
        }).join('') || `<div class="shadow-volume-empty">${getMsg('list_empty')}</div>`;
    };
    const loadShadowStorage = () => {
        Promise.all([
            window.pywebview?.api.list_shadow_snapshots() || Promise.resolve([]),
            window.pywebview?.api.get_shadow_storage?.() || Promise.resolve({ rows: [], error: null }),
        ]).then(([snaps, storageResult]) => {
            renderShadowVolumes(snaps, storageResult?.rows || [], storageResult?.error || null);
        }).catch(() => {});
    };
    const loadShadowSnapshots = () => {
        shadowState.mode = 'snapshots';
        shadowState.drive = '';
        shadowState.rel = '\\';
        const input = shadowEl('shadow_path_input');
        if (input) input.value = '';
        applyShadowMode();
        loadShadowStorage();
    };
    const loadShadowFiles = () => {
        const box = shadowEl('shadow_files_widget');
        if (!box) return;
        window.pywebview?.api.list_shadow_files(shadowState.drive, shadowState.rel).then(data => {
            const entries = (data.entries || []).slice()
                .sort((a, b) => (b.isDir - a.isDir) || a.name.localeCompare(b.name));
            box.innerHTML = entries.map(e => {
                const relPath = shadowState.rel + e.name + (e.isDir ? '\\' : '');
                const name = e.name + (e.isDir ? '\\' : '');
                return `<div class="shadow-file-row${e.isDir ? ' is-dir' : ''}"${e.isDir ? ` data-path="${relPath}"` : ''}>`
                    + (e.isDir
                        ? `<svg class="shadow-file-chevron"><use href="#i-chevron-left"/></svg>`
                        : `<input type="checkbox" value="${relPath}">`)
                    + `<span class="shadow-file-name">${name}</span>`
                    + `<span class="shadow-file-size">${e.isDir ? '' : fmtShadowSize(e.size)}</span>`
                    + `<span class="shadow-file-mtime">${fmtShadowTime(e.mtime)}</span>`
                    + `</div>`;
            }).join('') || `<div class="shadow-volume-empty">${getMsg('list_empty')}</div>`;
            const input = shadowEl('shadow_path_input');
            if (input) input.value = shadowState.rel;
        }).catch(() => {});
    };
    const shadowEnterBrowse = (drive) => {
        shadowState.mode = 'files';
        shadowState.drive = drive;
        shadowState.rel = '\\';
        applyShadowMode();
        loadShadowFiles();
    };
    const shadowGoPath = () => {
        if (shadowState.mode !== 'files') return;
        const input = shadowEl('shadow_path_input');
        if (input && input.value.trim()) {
            shadowState.rel = shadowNormalizeRel(input.value.trim());
        }
        loadShadowFiles();
    };
    const shadowGoUp = () => {
        if (shadowState.mode !== 'files') return;
        const rel = shadowState.rel.replace(/\\+$/, '');
        const parent = rel.slice(0, -1).replace(/\\[^\\]*$/, '');

        if (!parent) {
            // 根目录再往上一级 = 回卷列表
            loadShadowSnapshots();
            return;
        }

        shadowState.rel = parent;
        loadShadowFiles();
    };
    // 目录行 dataset.path 带尾部反斜杠(\Users\):进入时必须剥掉,
    // 否则「上一级」的 slice(0,-1) 只会吃掉斜杠本身,一级子目录
    // 点上一级会被当成根目录直接弹回卷列表
    const shadowNormalizeRel = (rel) => {
        const clean = String(rel || '').replace(/\\+/g, '\\');
        return clean.length > 1 ? clean.replace(/\\$/, '') : '\\';
    };

    shadowEl('shadow_storage')?.addEventListener('click', (event) => {
        const btn = event.target.closest?.('button[data-act]');
        if (!btn) return;
        const row = btn.closest('.shadow-volume-row');
        if (!row) return;
        const drive = row.dataset.drive;
        if (btn.dataset.act === 'browse') shadowEnterBrowse(drive);
        else if (btn.dataset.act === 'delete') {
            window.pywebview?.api.delete_shadow_snapshot(drive).then(() => loadShadowSnapshots());
        }
    });
    shadowEl('shadow_go_btn')?.addEventListener('click', shadowGoPath);
    shadowEl('shadow_up_btn')?.addEventListener('click', shadowGoUp);
    shadowEl('shadow_up_dir_btn')?.addEventListener('click', shadowGoUp);
    shadowEl('shadow_home_btn')?.addEventListener('click', () => {
        if (shadowState.mode === 'files') loadShadowSnapshots();
    });

    // 文件列表:点目录行进入;恢复只认勾选的文件
    shadowEl('shadow_files_widget')?.addEventListener('click', (event) => {
        if (event.target.closest?.('input[type="checkbox"]')) return;
        const row = event.target.closest?.('.shadow-file-row.is-dir');

        if (!row) return;

        shadowState.rel = shadowNormalizeRel(row.dataset.path || '\\');
        loadShadowFiles();
    });
    shadowEl('shadow_restore_btn')?.addEventListener('click', () => {
        const checked = [...document.querySelectorAll('#shadow_files_widget input[type="checkbox"]:checked')]
            .map(cb => cb.value);

        if (!checked.length) return;
        Promise.all(checked.map(p => window.pywebview?.api.restore_shadow_file(shadowState.drive, p)))
            .then(() => loadShadowFiles())
            .catch(() => {});
    });

    shadowEl('shadow_path_input')?.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') shadowGoPath();
    });

    // 当前目录内搜索:过滤已渲染行(不重复请求后端)
    shadowEl('shadow_search_input')?.addEventListener('input', (event) => {
        const needle = String(event.target.value || '').toLowerCase();
        document.querySelectorAll('#shadow_files_widget .shadow-file-row').forEach((row) => {
            const name = row.querySelector('.shadow-file-name')?.textContent.toLowerCase() || '';
            row.style.display = (!needle || name.includes(needle)) ? '' : 'none';
        });
    });

    // 审计页「回滚此进程」:确认后按最近一次勒索告警的 pid 回滚
    document.getElementById('audit_rollback_btn')?.addEventListener('click', async () => {
        const btn = document.getElementById('audit_rollback_btn');
        const pid = parseInt(btn?.dataset.pid || '0', 10);

        if (!pid) return;

        const ok = await window.pywebview.api.show_confirm(
            getMsg('audit_rollback'), getMsg('audit_rollback_confirm'));

        if (ok) window.pywebview.api.rollback_ransomware_pid(pid);
    });

        if (targetId === 'release_window' && window.pywebview) {
            window.pywebview.api.list_release_records().then(data => {
                renderDataGrid('#release_window', buildReleaseRows(data), cols.release, 'value', false);
            }).catch(() => {});
        }

        if (targetId === 'audit_window' && window.pywebview) {
            const auditActions = ['Ransomware Heuristic', 'Behavior Snapshot', 'Behavior Rollback', 'Agent Elevated'];
            window.pywebview.api.get_logs(1000).then(logs => {
                const rows = logs.filter(l => auditActions.includes(String(l.action || ''))).map(l => ({
                    id: l.id, timeStr: l.time_str || '',
                    levelText: l.level || '-',
                    actionText: l.action || '-',
                    detail: String(l.detail || '').replace(/\n/g, ' '),
                }));
                renderDataGrid('#audit_window', rows, cols.audit, 'id', true);

                // 「回滚此进程」:目标=日志里最近一条勒索告警的 pid;
                // 没有告警行时按钮保持禁用
                const latestRansom = logs.find(l => String(l.action || '') === 'Ransomware Heuristic' && l.pid > 4);
                const btn = document.getElementById('audit_rollback_btn');

                if (btn) {
                    btn.disabled = !latestRansom;
                    btn.dataset.pid = latestRansom ? String(latestRansom.pid) : '';
                }
            }).catch(() => {});
        }

        if (targetId === 'shadow_window' && window.pywebview) {
            loadShadowSnapshots();
        }

        if (targetId === 'about_window') loadChangelogs();
        if (targetId === 'ai_window') refreshAiTokenUsage();
        if (targetId === 'home_window') {
            if (homeLogFilter === 'pending') fetchPendingThreatQueue();
            if (homeLogDirty) renderHomeLogs();
        }

        if (targetId === 'log_export_window' && window.pywebview) {
            window.pywebview.api.get_logs().then(logs => {
                const logList = logs.reverse().map(log => ({ time_str: `[${log.time_str}]`, level: log.level, action: log.action, source: log.source || translateLogDetail(log.detail) || '-', id: log.id }));
                renderDataGrid('#log_export_window', logList, cols.log, 'id', true);
            });
        }
    };

    window.addVirusResult = (label, path) => {
        if (!appState.virusMap.has(path)) {
            appState.virusResults.push({ label, path });
            appState.virusMap.set(path, true);
            syncScanEmpty();
            const widget = document.querySelector('#scan_window .virus-widget');
            if (widget && widget.renderData) {
                if (window.virusRenderTimeout) clearTimeout(window.virusRenderTimeout);
                window.virusRenderTimeout = setTimeout(() => widget.renderData(widget.gridState.filterText, false), 50);
            }
        }
    };

    // —— 扫描/删除进度路径的中段省略 ————————————————————————————————————————
    // 长路径压缩成「最前面路径 + … + 文件名」（如 C:/Users/…/manifest.json），
    // 横向滚动条由 CSS 收掉；窗口/布局变化时按当前宽度重新计算省略位置。
    // 测量用 canvas measureText，不触发布局重排；宽度/字体/路径都没变时直接跳过。
    const progressPathView = (() => {
        const ELLIPSIS = '…';
        let measurer = null;
        let lastSig = '';

        const measureWidth = (style, text) => {
            if (!measurer) measurer = document.createElement('canvas');
            const ctx = measurer.getContext('2d');
            ctx.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
            return ctx.measureText(text).width;
        };

        // 最大的 n：前缀 text.slice(0, n) 拼上 suffix 后不超过 budget
        const fitPrefix = (text, suffix, budget, width) => {
            let lo = 0, hi = text.length;
            while (lo < hi) {
                const mid = (lo + hi + 1) >> 1;
                if (width(text.slice(0, mid) + suffix) <= budget) lo = mid; else hi = mid - 1;
            }
            return lo;
        };

        // 最大的 n：text 的末 n 个字符拼上省略号后不超过 budget
        const fitSuffix = (text, budget, width) => {
            let lo = 0, hi = text.length;
            while (lo < hi) {
                const mid = (lo + hi + 1) >> 1;
                if (width(ELLIPSIS + text.slice(text.length - mid)) <= budget) lo = mid; else hi = mid - 1;
            }
            return lo;
        };

        const render = (el) => {
            const full = el.dataset.fullPath;
            if (full == null) return;
            const style = getComputedStyle(el);
            const avail = el.clientWidth - 1; // 1px 余量：防亚像素取整把最后一个字符挤溢出
            if (avail <= 0) return;           // 页面隐藏等场景：等可见后由 resize/RO 再触发
            const sig = `${avail}|${style.fontStyle}|${style.fontWeight}|${style.fontSize}|${style.fontFamily}|${full}`;
            if (sig === lastSig) return;      // 宽度/字体/路径都没变，不必重算
            const width = (text) => measureWidth(style, text);

            let result = full;
            if (width(full) > avail) {
                // 尾部取文件名（最后一段）；路径以分隔符结尾时回退取最后一段目录名
                const lastSep = Math.max(full.lastIndexOf('\\'), full.lastIndexOf('/'));
                let headText = '', tailShown = full;
                if (lastSep >= 0) {
                    if (lastSep === full.length - 1) {
                        const prevSep = Math.max(full.slice(0, lastSep).lastIndexOf('\\'), full.slice(0, lastSep).lastIndexOf('/'));
                        headText = prevSep >= 0 ? full.slice(0, prevSep + 1) : '';
                        tailShown = prevSep >= 0 ? full[lastSep] + full.slice(prevSep + 1) : full;
                    } else {
                        headText = full.slice(0, lastSep + 1);
                        tailShown = full[lastSep] + full.slice(lastSep + 1);
                    }
                }
                if (width(ELLIPSIS + tailShown) <= avail) {
                    // 1）收紧头部：优先按完整路径段回退，段都放不下再按字符回退
                    let n = fitPrefix(headText, ELLIPSIS + tailShown, avail, width);
                    if (n > 0 && n < headText.length) {
                        // 只向后吸附到段边界，不展示半截目录名（lastIndexOf 负 fromIndex 会全串搜索，必须挡住）
                        const sepIdx = Math.max(headText.lastIndexOf('\\', n - 1), headText.lastIndexOf('/', n - 1));
                        if (sepIdx >= 0) n = sepIdx + 1;
                    }
                    result = headText.slice(0, n) + ELLIPSIS + tailShown;
                } else {
                    // 2）头部清空仍放不下：从尾部前端截，保住文件名结尾（扩展名）
                    const n = fitSuffix(tailShown, avail, width);
                    result = ELLIPSIS + tailShown.slice(tailShown.length - n);
                }
            }
            el.textContent = result;
            lastSig = sig;
        };

        const refresh = () => {
            const el = document.getElementById('progress_text');
            // 只在「路径态」刷新：消息态由 data-i18n / data-dynamic-msg 管理，不能被旧路径盖掉
            if (!el || el.hasAttribute('data-i18n') || el.hasAttribute('data-dynamic-msg')) return;
            render(el);
        };

        const renderPath = (el, path) => {
            el.removeAttribute('data-i18n');
            el.removeAttribute('data-dynamic-msg');
            el.dataset.fullPath = String(path == null ? '' : path);
            render(el);
        };

        // 窗口/布局变化 → 按新宽度重新省略（rAF 合帧；RO 兜住不经过窗口 resize 的布局变化）
        let rafId = 0;
        const scheduleRefresh = () => {
            if (rafId) return;
            rafId = requestAnimationFrame(() => { rafId = 0; refresh(); });
        };
        window.addEventListener('resize', scheduleRefresh);
        if (typeof ResizeObserver === 'function') {
            const ro = new ResizeObserver(scheduleRefresh);
            if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => ro.observe(document.getElementById('progress_text')), { once: true });
            else ro.observe(document.getElementById('progress_text'));
        }

        return { renderPath };
    })();

    window.updateScanProgress = (path) => {
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'status_scanning'); title.textContent = getMsg('status_scanning'); }
        if (text) progressPathView.renderPath(text, path);
    };

    window.updateDeleteProgress = (path) => {
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'status_deleting'); title.textContent = getMsg('status_deleting'); }
        if (text) progressPathView.renderPath(text, path);
    };

    window.finishScan = (msgData, count) => {
        appState.scanning = false;
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'scan_virus'); title.textContent = getMsg('scan_virus'); }
        if (text) {
            if (typeof msgData === 'object' && msgData !== null) {
                text.removeAttribute('data-i18n');
                text.dataset.dynamicMsg = JSON.stringify(msgData);
                text.textContent = msgData[appState.lang] || msgData["english_switch"];
            } else {
                text.removeAttribute('data-dynamic-msg');
                text.setAttribute('data-i18n', msgData);
                text.textContent = getMsg(msgData);
            }
        }
        const stopBtn = document.getElementById('stop_btn');
        if (stopBtn) {
            stopBtn.classList.add('hidden');
            stopBtn.disabled = false;
            delete stopBtn.dataset.stopping;
        }
        setScanGroupsVisible(true);
        changeScanSelectMode(count > 0 ? 'action' : 'scan');
    };

    const homeLogs = [];
    let homeLogFilter = 'all';
    let homeLogRenderTimer = null;

    let homeLogDirty = false;
    let homeLogSortDesc = true;
    let homeLogBackfillInFlight = false;

    // 待处理告警筛选:展示当前弹窗队列(与日志流无关),由 get_pending_threat_queue 提供
    let pendingThreatEvents = [];

    const renderPendingThreatList = (listUl) => {
        if (!pendingThreatEvents.length) {
            listUl.innerHTML = '<li class="home-log-empty">' + escapeHtml(getMsg('pending_threats_empty')) + '</li>';
            return;
        }
        listUl.innerHTML = pendingThreatEvents.map(e => {
            const title = String(e.title || '');
            const count = Number(e.count) || 1;
            const active = !!e.active;
            const meta = '×' + count + (active ? ' · ' + getMsg('pending_threats_active') : '');
            return '<li class="home-log-item lv-PENDING' + (active ? ' is-active' : '') + '" title="' + escapeHtml(title) + '">'
                + '<span class="hl-level">' + escapeHtml(getMsg('pending_threats')) + '</span>'
                + '<span class="hl-action">' + escapeHtml(title) + '</span>'
                + '<span class="hl-source">' + escapeHtml(meta) + '</span>'
                + '</li>';
        }).join('');
    };

    const applyPendingThreatQueue = (queue) => {
        pendingThreatEvents = Array.isArray(queue?.events) ? queue.events : [];
        if (homeLogFilter === 'pending') renderHomeLogs();
    };

    const fetchPendingThreatQueue = async () => {
        if (!window.pywebview?.api?.get_pending_threat_queue) return;
        try {
            applyPendingThreatQueue(await window.pywebview.api.get_pending_threat_queue());
        } catch (error) { console.error('Pending threats queue failed', error); }
    };
    window.fetchPendingThreatQueue = fetchPendingThreatQueue;

    // 空面板文案,两种情况分开说:一条日志都没有(新装首启的常态) vs 当前筛选没命中(换筛选就有)。
    // 前者原来直接写空字符串,整块圆角面板是一片空白,看不出是没数据还是加载失败。
    // 单独抽出来是因为 startup 的 backfill 空分支也要用它 —— 那里不能走 renderHomeLogs(见下方注释)。
    const paintHomeLogEmpty = () => {
        const listUl = document.getElementById('home_log_list');
        if (!listUl || homeLogFilter === 'pending') return;  // 待处理告警有自己的空态
        listUl.innerHTML = '<li class="home-log-empty">'
            + escapeHtml(getMsg(homeLogs.length ? 'log_filter_empty' : 'log_empty')) + '</li>';
    };

    const backfillHomeLogs = () => {
        if (!window.pywebview || homeLogBackfillInFlight) return;
        homeLogBackfillInFlight = true;
        window.pywebview.api.get_logs().then(logs => {
            homeLogBackfillInFlight = false;
            // 无历史日志时直接返回:绝不再回调 renderHomeLogs——
            // 空列表会再次触发 backfill,形成互递归把主线程微任务饿死(新装首启零日志即假死)
            // 但面板本身要有话说,否则新装首启是一整块空白,故在这里直接落空态文案。
            if (!logs || !logs.length) { paintHomeLogEmpty(); return; }
            const merged = [...logs];
            homeLogs.forEach(l => { if (!merged.some(m => m.id === l.id)) merged.push(l); });
            homeLogs.length = 0;
            merged.slice(-200).forEach(l => homeLogs.push(l));
            renderHomeLogs();
        }).catch(err => {
            homeLogBackfillInFlight = false;
            // 失败同样不回调渲染:理由同上,避免 backfill<->render 互递归
            window.pywebview.api.report_ui_error('home-log-backfill', 'failed: ' + String(err && err.message || err));
        });
    };

    const renderHomeLogs = () => {
        homeLogDirty = false;
        const listUl = document.getElementById('home_log_list');
        if (!listUl) return;
        if (!document.getElementById('home_window')?.classList.contains('active')) {
            homeLogDirty = true;
            return;
        }

        if (homeLogFilter === 'pending') {
            renderPendingThreatList(listUl);
            return;
        }

        // 智能体筛选:三类审计动作(检测/提权/事件关联),跨 INFO/WARN 两个级别
        const agentActions = ['Agent Detected', 'Agent Elevated', 'Agent Related Event'];
        const data = (homeLogFilter === 'all' ? homeLogs
            : homeLogFilter === 'agent' ? homeLogs.filter(l => agentActions.includes(String(l.action || '')))
            : homeLogs.filter(l => l.level === homeLogFilter))
            .slice(-200)
            .sort((a, b) => (homeLogSortDesc ? -1 : 1) * String(a.time_str || '').localeCompare(String(b.time_str || '')));

        if (!data.length) {
            paintHomeLogEmpty();
            if (!homeLogs.length) backfillHomeLogs();
            return;
        }

        listUl.innerHTML = data.map(e => {
            const lv = String(e.level || '');
            const actionRaw = String(e.action || '');
            const actionText = getMsg(actionRaw) !== actionRaw ? getMsg(actionRaw) : actionRaw;
            const attrs = lv === 'BLOCK'
                ? ' data-action="' + escapeHtml(actionRaw) + '" data-pid="' + escapeHtml(String(e.pid ?? '')) + '" data-path="' + escapeHtml(String(e.source || '')) + '"'
                : '';
            const sourceText = String(e.source || translateLogDetail(e.detail) || '');
            const rowText = [e.time_str || '', getMsg(lv) || lv, actionText, sourceText].join('\t');
            const copyText = rowText + (e.detail && e.detail !== sourceText ? '\n' + e.detail : '');
            // 悬停提示给全量信息:行内只放得下 source(如智能体网络只有进程名),
            // 端点/原因这类 detail 补进 tooltip,换行在原生提示里正常分行
            const hoverText = e.detail && String(e.detail) !== sourceText
                ? (sourceText ? sourceText + '\n' + e.detail : String(e.detail))
                : sourceText;
            return '<li class="home-log-item lv-' + escapeHtml(lv) + '" data-copy-text="' + escapeHtml(copyText) + '"' + attrs + '>'
                + '<span class="hl-time">' + escapeHtml(e.time_str || '') + '</span>'
                + '<span class="hl-level">' + escapeHtml(getMsg(lv) || lv) + '</span>'
                + '<span class="hl-action">' + escapeHtml(actionText) + '</span>'
                + '<span class="hl-source" title="' + escapeHtml(hoverText) + '">' + escapeHtml(sourceText) + '</span>'
                + '</li>';
        }).join('');
    };

    const scheduleHomeLogRender = () => {
        clearTimeout(homeLogRenderTimer);
        homeLogRenderTimer = setTimeout(renderHomeLogs, 300);
    };

    let logGridTimer = null;
    let logGridBusy = false;
    let logGridDirty = false;
    const refreshLogGrid = async () => {
        logGridTimer = null;
        if (logGridBusy || !logGridDirty) return;
        if (!document.getElementById('log_export_window')?.classList.contains('active')) return;
        if (document.body.classList.contains('resizing-active')) {
            logGridTimer = setTimeout(refreshLogGrid, 300);
            return;
        }
        logGridBusy = true;
        logGridDirty = false;
        try {
            const logs = await window.pywebview.api.get_logs();
            if (document.getElementById('log_export_window')?.classList.contains('active')) {
                const logList = logs.reverse().map(log => ({ time_str: `[${log.time_str}]`, level: log.level, action: log.action, source: log.source || translateLogDetail(log.detail) || '-', id: log.id }));
                renderDataGrid('#log_export_window', logList, cols.log, 'id', true);
            }
        } catch (error) { console.error('Log refresh failed', error); }
        finally {
            logGridBusy = false;
            if (logGridDirty && logGridTimer === null) logGridTimer = setTimeout(refreshLogGrid, 300);
        }
    };
    window.updateLogs = (entry) => {
        if (!entry) return;
        if (entry && entry.id && !homeLogs.some(l => l.id === entry.id)) {
            homeLogs.push(entry);
            if (homeLogs.length > 200) homeLogs.splice(0, homeLogs.length - 200);
            scheduleHomeLogRender();
        }

        if (document.getElementById('log_export_window')?.classList.contains('active') && window.pywebview) {
            logGridDirty = true;
            if (!logGridBusy && logGridTimer === null) logGridTimer = setTimeout(refreshLogGrid, 300);
        }

    };

    window.triggerContextScan = (targets) => {
        if (appState.scanning) return;
        switchPage('scan_window');
        if (window.pywebview) {
            appState.scanning = true;
            appState.virusMap.clear();
            appState.virusResults = [];
            renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', true);
            setScanGroupsVisible(false);
            const stopBtn = document.getElementById('stop_btn');
            if (stopBtn) { stopBtn.classList.remove('hidden'); stopBtn.disabled = false; delete stopBtn.dataset.stopping; }
            changeScanSelectMode('scan');
            
            const title = document.querySelector('#scan_window .section-title');
            const text = document.getElementById('progress_text');
            if (title) { title.setAttribute('data-i18n', 'status_scanning'); title.textContent = getMsg('status_scanning'); }
            if (text) { text.setAttribute('data-i18n', 'msg_init'); text.removeAttribute('data-dynamic-msg'); text.textContent = getMsg('msg_init'); }
            
            const paths = Array.isArray(targets) ? targets : [targets];
            window.pywebview.api.start_scan(paths);
        }
    };

    window.revertSwitch = () => {}; 

    document.querySelectorAll('[data-target]').forEach(btn => btn.addEventListener('click', (e) => switchPage(e.currentTarget.getAttribute('data-target'))));

    // --- 无障碍:卡片入口可聚焦 + 纯图标控件补可访问名 ---
    const navLabelKeys = {
        home_window: 'nav_home', scan_window: 'nav_scan', tool_window: 'nav_tool',
        protect_window: 'nav_protect', ai_window: 'nav_ai', setting_window: 'nav_settings',
    };
    const ctrlLabelKeys = {
        about_button: 'btn_about', minimize_button: 'btn_minimize',
        maximize_button: 'btn_maximize', close_button: 'btn_close',
    };

    const applyIconButtonLabels = () => {
        // 侧栏导航与窗口控制都是纯图标按钮:补 aria-label + title(悬停提示)
        Object.entries(navLabelKeys).forEach(([target, key]) => {
            const button = document.querySelector(`.nav-btn[data-target="${target}"]`);
            if (!button) return;
            button.setAttribute('aria-label', getMsg(key));
            button.title = getMsg(key);
        });
        Object.entries(ctrlLabelKeys).forEach(([id, key]) => {
            const button = document.getElementById(id);
            if (!button) return;
            button.setAttribute('aria-label', getMsg(key));
            button.title = getMsg(key);
        });
        // 最大化/还原是同一个按钮的两种状态,标签要跟着当前图标走
        const maximize = document.getElementById('maximize_button');
        if (maximize) {
            const maximized = document.getElementById('icon_restore')?.classList.contains('hidden') === false;
            maximize.setAttribute('aria-label', getMsg(maximized ? 'btn_restore' : 'btn_maximize'));
            maximize.title = getMsg(maximized ? 'btn_restore' : 'btn_maximize');
        }
        // 搜索框清空按钮(需随语言切换更新)
        document.querySelectorAll('.search-clear').forEach(button => {
            button.setAttribute('aria-label', getMsg('btn_clear_input'));
            button.title = getMsg('btn_clear_input');
        });
    };
    refreshIconButtonLabels = applyIconButtonLabels;

    // 输入框右侧「圆形 + 叉号」清空按钮:统一注入,避免在每处 HTML 里重复写
    const attachClearButton = (container, input) => {
        if (container.querySelector('.search-clear')) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'search-clear';
        button.setAttribute('aria-label', getMsg('btn_clear_input'));
        button.title = getMsg('btn_clear_input');
        button.innerHTML = '<svg aria-hidden="true" focusable="false"><use href="#i-close"/></svg>';
        button.addEventListener('click', () => {
            input.value = '';
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.dispatchEvent(new Event('change', { bubbles: true }));
            input.focus();
        });
        container.appendChild(button);
        const sync = () => container.classList.toggle('has-value', input.value.length > 0);
        input.addEventListener('input', sync);
        input.addEventListener('change', sync);
        sync();
    };

    // 配置回填是 .value = 直接赋值,不触发 input/change,has-value 永远不会加上。
    // 这里显式按当前值重算一次,保证预填值的输入框也有清空按钮。
    const syncClearButtons = () => {
        document.querySelectorAll('.search-box, .input-clearable').forEach(box => {
            const input = box.querySelector('input');
            if (input) box.classList.toggle('has-value', input.value.length > 0);
        });
        const modelInput = document.getElementById('ai_model_input');
        const modelClear = document.getElementById('ai_model_clear');
        if (modelInput && modelClear) modelClear.hidden = !modelInput.value.length;
    };

    const initSearchClearButtons = () => {
        document.querySelectorAll('.search-box').forEach(box => {
            const input = box.querySelector('input');
            if (input) attachClearButton(box, input);
        });

        // 裸输入框:包一层 .input-clearable,按钮绝对定位在右侧。
        // #ai_model_input 已有自己的 model-combo-clear,跳过以免双按钮。
        document.querySelectorAll('input[type="text"], input[type="password"], input[type="number"]').forEach(input => {
            if (input.closest('.search-box') || input.closest('.input-clearable')) return;
            if (input.id === 'ai_model_input') return;
            const wrapper = document.createElement('div');
            wrapper.className = 'input-clearable';
            input.parentNode.insertBefore(wrapper, input);
            wrapper.appendChild(input);
            // 数字框右侧有原生步进箭头,清空按钮左移避开
            if (input.type === 'number') wrapper.classList.add('has-spinner');
            attachClearButton(wrapper, input);
        });
    };

    const makeCardEntriesAccessible = () => {
        document.querySelectorAll('[data-target]').forEach(element => {
            if (element.tagName === 'BUTTON' || element.tagName === 'A') return;
            element.tabIndex = 0;
            element.setAttribute('role', 'button');
            if (!element.hasAttribute('aria-label')) {
                const title = element.querySelector('.item-info h2, h2, .title')?.textContent?.trim();
                if (title) element.setAttribute('aria-label', title);
            }
            // 卡片内的箭头按钮只是视觉修饰:移出焦点序列,避免重复焦点与嵌套交互元素
            element.querySelectorAll('.icon-action-btn').forEach(icon => {
                icon.tabIndex = -1;
                icon.setAttribute('aria-hidden', 'true');
            });
        });
    };
    makeCardEntriesAccessible();
    initSearchClearButtons();
    applyIconButtonLabels();

    // 卡片入口支持回车/空格激活(与原生 button 一致)
    document.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        const card = event.target?.closest?.('[data-target]');
        if (!card || card.tagName === 'BUTTON' || card.tagName === 'A') return;
        if (event.target !== card && event.target.closest('button, input, select, textarea, a')) return;
        event.preventDefault();
        card.click();
    });
    document.getElementById('quick_scan_btn')?.addEventListener('click', () => { if (!appState.scanning) { switchPage('scan_window'); triggerScan('smart'); }});
    document.getElementById('quick_update_btn')?.addEventListener('click', () => checkForUpdates());
    document.getElementById('stop_btn')?.addEventListener('click', async (e) => {
        const stopBtn = e.currentTarget;
        if (!window.pywebview || stopBtn.dataset.stopping === '1') return;
        stopBtn.dataset.stopping = '1';
        try {
            await window.pywebview.api.stop_scan();
        } finally {
            delete stopBtn.dataset.stopping;
        }
    });
    document.getElementById('theme_select')?.addEventListener('change', (e) => { applyTheme(e.target.value); window.pywebview?.api.update_config('theme', e.target.value); });
    document.getElementById('lang_select')?.addEventListener('change', (e) => { translateText(e.target.value); window.pywebview?.api.update_config('language', e.target.value); });

    const syncInteractiveTimeoutState = () => {
        document.querySelectorAll('[data-setting-parent]').forEach(row => {
            const parent = document.querySelector(`[data-config-key="${row.dataset.settingParent}"]`);
            // 递归可见性:父开关所在行自身被隐藏(如三级行依赖二级行)时同样隐藏
            const parentRow = parent?.closest('.list-item');
            const parentVisible = !parentRow || !parentRow.classList.contains('hidden');
            const visible = !appState.firstLaunch && !!parent?.checked && parentVisible;
            row.classList.toggle('hidden', !visible);
            row.querySelectorAll('input, button').forEach(control => {
                control.disabled = !visible || parent.disabled || control.dataset.pending === '1';
            });
        });
        const interactive = document.querySelector('[data-config-key="interactive_switch"]');
        const automatic = document.querySelector('[data-config-key="interactive_auto_block"]');
        const timeoutInput = document.getElementById('interactive_timeout_input');
        // AI 輔助決策與超時自動攔截互斥:AI 開啟時自動攔截置灰,懸浮提示避讓原因
        const aiAssist = document.querySelector('[data-config-key="ai_assist_switch"]');
        const aiAutoExec = document.querySelector('[data-config-key="ai_auto_execute"]');
        const aiActive = !!aiAssist?.checked;
        // AI 辅助决策开启即避让:交互模式的超时处理(自动拦截/超时输入)整体停用;
        // 超时执行 AI 建议由二级开关另行接管(见 get_interactive_timeout)
        const aiMutex = aiActive;
        const aiMutexHint = aiMutex ? getMsg('ai_decision_hint') : '';
        if (automatic) {
            automatic.disabled = appState.firstLaunch || !interactive?.checked || interactive.disabled || aiMutex || automatic.dataset.pending === '1';
            automatic.title = aiMutexHint;
            automatic.closest('.list-item')?.setAttribute('title', aiMutexHint);
        }
        if (aiAutoExec && aiAssist && !aiActive) {
            aiAutoExec.checked = false;
        }
        if (timeoutInput) {
            timeoutInput.disabled = appState.firstLaunch || !interactive?.checked || interactive.disabled || aiActive || !automatic?.checked || automatic.disabled;
            timeoutInput.closest('.list-item')?.classList.toggle('hidden', appState.firstLaunch || !interactive?.checked || !automatic?.checked);
        }
    };

    document.getElementById('ai_auto_timeout_input')?.addEventListener('change', (e) => {
        if (!window.pywebview) return;
        let value = parseInt(e.target.value, 10);
        if (!Number.isFinite(value)) value = 60;
        value = Math.min(Math.max(value, 5), 600);
        e.target.value = value;
        window.pywebview.api.update_config('ai_auto_execute_timeout', value);
    });

    // 延迟启动秒数:与后端 AI_DELAY_MIN/MAX 保持一致(1–30 秒)
    document.getElementById('ai_delay_seconds_input')?.addEventListener('change', (e) => {
        if (!window.pywebview) return;
        let value = parseInt(e.target.value, 10);
        if (!Number.isFinite(value)) value = 3;
        value = Math.min(Math.max(value, 1), 30);
        e.target.value = value;
        window.pywebview.api.update_config('ai_delay_seconds', value);
    });

    document.getElementById('interactive_timeout_input')?.addEventListener('change', (e) => {
        if (!window.pywebview) return;
        let value = parseInt(e.target.value, 10);
        if (!Number.isFinite(value)) value = 30;
        value = Math.min(Math.max(value, 5), 300);
        e.target.value = value;
        window.pywebview.api.update_config('interactive_timeout', value);
    });

    // AI+ 页:本地/云端分流程(切换只改界面,字段统一由保存按钮提交)
    const AI_PLACEHOLDERS = {
        local: { url: 'http://127.0.0.1:11434/v1', model: 'qwen2.5:7b' },
        cloud: { url: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
    };
    // —— AI+ 页:按需加载与交互(抑制规则 / P3 草案 / P4 智能体 / Ollama)——
    var loadAiPageData;
    const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
    const scopeLabel = key => getMsg(`suppress_scope_${key}`) || key;
    let aiPageLoaded = false;

    loadAiPageData = async () => {
        const api = window.pywebview?.api;
        if (!api || aiPageLoaded) return;
        aiPageLoaded = true;
        // 进页面即扫一次进程(原「扫描本机」按钮的职责),再渲染活动列表与已安装图标
        try { await api.scan_agent_processes?.(); } catch (error) { console.error('Agent scan failed', error); }
        await Promise.all([renderSuppressionRules(), renderDrafts(), renderAgentActivity(), renderAgentIcons()]);
    };

    const renderSuppressionRules = async () => {
        const list = document.getElementById('suppress_list');
        const empty = document.getElementById('suppress_empty');
        if (!list) return;
        try {
            const rules = await window.pywebview.api.get_suppression_rules();
            empty?.classList.toggle('hidden', rules.length > 0);
            list.replaceChildren(...rules.map(rule => {
                const row = document.createElement('div');
                row.className = 'list-item suppress-row';
                const expired = rule.expires > 0 && rule.expires * 1000 < Date.now();
                row.innerHTML = `<div class="item-info"><p class="suppress-title">${esc(scopeLabel(rule.scope))}`
                    + ` · <span class="mono">${esc(rule.sha256.slice(0, 16))}…</span>`
                    + `${rule.signer ? ` · <span class="mono">${esc(rule.signer.slice(0, 12))}…</span>` : ''}</p>`
                    + `<p class="ai-hint">${esc(rule.note || rule.reason)} · ${getMsg('suppress_hits')}: ${rule.hits}`
                    + ` · ${getMsg('suppress_expires')}: ${new Date(rule.expires * 1000).toLocaleDateString()}`
                    + `${rule.source === 'ai' ? ' · AI' : ''}${expired ? ' · ⚠' : ''}</p></div>`;
                const del = document.createElement('button');
                del.className = 'modern-btn';
                del.textContent = getMsg('suppress_delete');
                del.addEventListener('click', async () => {
                    if (await window.pywebview.api.delete_suppression_rule(rule.id)) renderSuppressionRules();
                });
                row.appendChild(del);
                return row;
            }));
        } catch (error) { console.error('Suppression rules load failed', error); }
    };

    const renderDrafts = async () => {
        const list = document.getElementById('drafts_list');
        const empty = document.getElementById('drafts_empty');
        if (!list) return;
        try {
            const drafts = await window.pywebview.api.get_ai_rule_drafts();
            empty?.classList.toggle('hidden', drafts.length > 0);
            list.replaceChildren(...drafts.map(draft => {
                const row = document.createElement('div');
                row.className = 'list-item suppress-row';
                row.innerHTML = `<div class="item-info"><p class="mono">${esc(draft.sha256.slice(0, 24))}…</p>`
                    + `<p class="ai-hint">${esc(draft.note || draft.reason)} · AI</p></div>`;
                const ok = document.createElement('button');
                ok.className = 'modern-btn primary-btn';
                ok.textContent = getMsg('draft_approve');
                ok.addEventListener('click', async () => {
                    if (await window.pywebview.api.resolve_ai_rule_draft(draft.id, true)) {
                        aiPageLoaded = false; await loadAiPageData();
                    }
                });
                const no = document.createElement('button');
                no.className = 'modern-btn';
                no.textContent = getMsg('draft_reject');
                no.addEventListener('click', async () => {
                    if (await window.pywebview.api.resolve_ai_rule_draft(draft.id, false)) renderDrafts();
                });
                row.append(ok, no);
                return row;
            }));
        } catch (error) { console.error('Drafts load failed', error); }
    };

    // 智能体图标带:只显示本机已安装的(后端 L1 运行中 + L2 快捷方式/npm/安装路径)
    // 明细卡片默认收起,点图标带展开/收起;展开期间随刷新周期活更新
    const agentDetails = { open: false };

    const renderAgentIcons = async () => {
        const box = document.getElementById('ai_agent_icons');
        const empty = document.getElementById('ai_agent_none');
        if (!box) return;
        let installed = [];
        try {
            installed = (await window.pywebview?.api.list_installed_agents?.()) || [];
        } catch (error) { console.error('Installed agents load failed', error); }
        if (empty) empty.hidden = installed.length > 0;
        box.replaceChildren(...installed.map(agent => {
            const chip = document.createElement('span');
            chip.className = 'ai-chip';
            chip.title = agent.name;
            if (agent.logo) {
                const img = document.createElement('img');
                img.className = 'ai-chip-logo';
                img.src = `/static/img/logos/${agent.logo}`;
                img.alt = agent.name;
                img.dataset.letter = agent.letter || '?';
                img.dataset.color = agent.color || '#888';
                chip.appendChild(img);
            } else {
                // 没有方形图标(如 Aider 只有横版文字标):直接渲染字母徽标
                chip.innerHTML = agentBadge(agent.letter, agent.color);
            }
            return chip;
        }));
        bindChipLogoFallbacks();
    };

    const renderAgentActivity = async () => {
        const box = document.getElementById('ai_agent_results');
        const wrap = document.getElementById('ai_agent_results_item');
        if (!box) return;
        try {
            const activity = await window.pywebview.api.get_agent_activity();
            wrap?.classList.toggle('hidden', !agentDetails.open || activity.length === 0);
            box.replaceChildren(...activity.flatMap(item => {
                const p = document.createElement('p');
                p.className = 'ai-hint';
                // admin×N=提权进程数;✓=签名已验证;evt×N=相关拦截事件数。
                // 行缀是数据非 i18n 键,与「 pid」同风格
                p.textContent = `${item.name} · ${item.exe} · ${item.count} pid`
                    + (item.elevated ? ` · admin×${item.elevated}` : '')
                    + (item.verified ? ' · ✓' : '')
                    + (item.events ? ` · evt×${item.events}` : '');
                // 行为审计:本轮连接快照(端点行缩进排在产品行下)
                const net = (item.connections || []).map(c => {
                    const e = document.createElement('p');
                    e.className = 'ai-hint agent-net';
                    e.textContent = `↳ ${c.endpoint}`;
                    return e;
                });
                return [p, ...net];
            }));
        } catch (error) { console.error('Agent activity load failed', error); }
    };

    document.getElementById('ai_agent_icons')?.addEventListener('click', () => {
        agentDetails.open = !agentDetails.open;
        if (agentDetails.open) renderAgentActivity();
        else document.getElementById('ai_agent_results_item')?.classList.add('hidden');
    });

    document.getElementById('suppress_refresh')?.addEventListener('click', renderSuppressionRules);
    document.getElementById('drafts_generate')?.addEventListener('click', async () => {
        const api = window.pywebview?.api;
        if (!api) return;
        try {
            const res = await api.generate_ai_rule_drafts();
            if (res?.ok) { await renderDrafts(); }
            else window.pywebview.api.show_alert(getMsg('title_error'),
                res?.error === 'no_data' ? getMsg('draft_no_data') : getMsg('draft_failed'), 'warning');
        } catch (error) { console.error('Draft generation failed', error); }
    });
    // 模型名稱下拉组合框:首次聚焦时自动扫描,扫描结果缓存,点击输入框弹下拉选择
    const modelCombo = {
        models: null,   // null = 未扫描,[] = 扫描过但没找到
        scanning: false,
    };

    const renderModelMenu = (models) => {
        const menu = document.getElementById('ai_model_menu');
        const input = document.getElementById('ai_model_input');
        if (!menu || !input) return;
        menu.replaceChildren(...models.map(name => {
            const li = document.createElement('li');
            li.className = 'model-combo-option' + (name === input.value ? ' selected' : '');
            li.setAttribute('role', 'option');
            li.textContent = name;
            li.addEventListener('click', () => {
                // _selecting 阻止下方 focus() 重新触发 openModelMenu 导致下拉再次弹出
                modelCombo._selecting = true;
                input.value = name;   // 覆盖而非追加
                input.dispatchEvent(new Event('change'));
                closeModelMenu();
                modelCombo._selecting = false;
            });
            return li;
        }));
    };

    // 菜单相对输入框向上还是向下展开:排序方向与定位共用这一套判据
    const menuOpensUp = (input) => {
        const rect = input.getBoundingClientRect();
        const spaceBelow = window.innerHeight - rect.bottom - 8;
        const spaceAbove = rect.top - 8;
        return spaceBelow < 200 && spaceAbove > spaceBelow;
    };

    // 向下展开:倒序(新版本在上,离输入框最近);向上展开:正序(新版本在下,同样离输入框最近)
    const renderOrderedMenu = (matched, input) => {
        renderModelMenu(menuOpensUp(input) ? matched : [...matched].reverse());
    };

    const showModelMenu = (menu, input) => {
        // position: fixed 不受父级 overflow 裁剪;打开时按视口剩余空间决定向上/向下,
        // 并把 left/top/maxHeight 全部夹进视口,避免任何方向被裁切
        menu.classList.add('open');
        menu.hidden = false;
        const rect = input.getBoundingClientRect();
        const menuWidth = Math.min(Math.max(rect.width, 160), 320);
        const openUp = menuOpensUp(input);
        const spaceBelow = window.innerHeight - rect.bottom - 8;
        const spaceAbove = rect.top - 8;
        const avail = Math.max(120, openUp ? spaceAbove : spaceBelow);
        const height = Math.min(240, avail);
        let left = rect.right - menuWidth;
        left = Math.max(8, Math.min(left, window.innerWidth - menuWidth - 8));
        menu.style.width = menuWidth + 'px';
        menu.style.maxHeight = height + 'px';
        menu.style.left = left + 'px';
        if (openUp) {
            menu.style.top = 'auto';
            menu.style.bottom = (window.innerHeight - rect.top + 4) + 'px';
        } else {
            menu.style.bottom = 'auto';
            menu.style.top = (rect.bottom + 4) + 'px';
        }
        const inputEl = input || document.getElementById('ai_model_input');
        if (inputEl) inputEl.setAttribute('aria-expanded', 'true');
    };

    // fixed 定位在打开期间不跟随滚动:页面滚动/窗口改变时关闭,避免坐标漂移悬空;
    // 但菜单自身滚动(滚轮/拖滚动条)不能关——滚动源在菜单内时忽略
    const menuViewportHandler = (event) => {
        const menu = document.getElementById('ai_model_menu');
        if (!menu || !menu.classList.contains('open')) return;
        if (event.target instanceof Node && menu.contains(event.target)) return;
        closeModelMenu();
    };
    window.addEventListener('scroll', menuViewportHandler, { capture: true, passive: true });
    window.addEventListener('resize', menuViewportHandler, { passive: true });

    const closeModelMenu = () => {
        const menu = document.getElementById('ai_model_menu');
        const input = document.getElementById('ai_model_input');
        if (!menu) return;
        menu.classList.remove('open');
        menu.hidden = true;
        if (input) input.setAttribute('aria-expanded', 'false');
    };

    // 候选框搬到 body 下:fixed 定位只要祖先带 transform/filter,包含块就会从视口
    // 变成那个祖先,视口坐标按错坐标系解释、菜单飞到页面别处;body 无 transform 最稳
    const modelMenuHost = document.getElementById('ai_model_menu');
    if (modelMenuHost && modelMenuHost.parentElement !== document.body) {
        document.body.appendChild(modelMenuHost);
    }

    const scanModels = async () => {
        const api = window.pywebview?.api;
        if (!api || modelCombo.scanning) return;
        modelCombo.scanning = true;
        const hint = document.getElementById('ai_models_hint');
        if (hint) hint.textContent = '…';
        try {
            const res = await api.scan_local_ai_models();
            // 升序存储为规范序;展示方向由菜单相对输入框的位置决定(renderOrderedMenu)
            modelCombo.models = res?.ok && res.models?.length ? [...res.models].sort() : [];
            if (hint) {
                if (modelCombo.models.length) {
                    // 提示行固定倒序,新版本排最前
                    hint.textContent = [...modelCombo.models].reverse().join(', ');
                } else {
                    hint.textContent = getMsg('ollama_none');
                }
            }
        } catch (error) {
            console.error('Model scan failed', error);
            modelCombo.models = [];
            if (hint) hint.textContent = getMsg('ollama_none');
        } finally {
            modelCombo.scanning = false;
        }
    };

    const openModelMenu = async () => {
        const menu = document.getElementById('ai_model_menu');
        const input = document.getElementById('ai_model_input');
        if (!menu || !input) return;
        if (!modelCombo.models) {
            await scanModels();
        }
        if (!modelCombo.models?.length) return;
        renderOrderedMenu(filterModels(input.value), input);
        showModelMenu(menu, input);
    };

    // 输入内容 → 下拉列表同步筛选(子串匹配,大小写不敏感)
    const filterModels = (query) => {
        if (!modelCombo.models) return [];
        const q = String(query || '').trim().toLowerCase();
        if (!q) return modelCombo.models;
        return modelCombo.models.filter(m => m.toLowerCase().includes(q));
    };

    const input = document.getElementById('ai_model_input');
    const clear = document.getElementById('ai_model_clear');
    if (input) {
        input.addEventListener('focus', () => { if (!modelCombo._selecting) openModelMenu(); });
        input.addEventListener('click', () => { if (!modelCombo._selecting) openModelMenu(); });
        // 输入时同步筛选:无匹配则收起,避免空盒子悬着
        input.addEventListener('input', () => {
            if (!modelCombo.models) return;
            const matched = filterModels(input.value);
            const menu = document.getElementById('ai_model_menu');
            if (!menu) return;
            if (!matched.length) { closeModelMenu(); return; }
            renderOrderedMenu(matched, input);
            if (!menu.classList.contains('open')) showModelMenu(menu, input);
        });
    }
    if (clear) {
        const syncClear = () => { clear.hidden = !(input && input.value.length > 0); };
        input?.addEventListener('input', syncClear);
        input?.addEventListener('change', syncClear);
        clear.addEventListener('click', () => {
            if (!input) return;
            input.value = '';
            input.dispatchEvent(new Event('change'));
            input.focus();
            syncClear();
        });
    }
    // 点击菜单外或按 Esc 关闭下拉(菜单本体已挂 body,要一并豁免)
    document.addEventListener('click', (e) => {
        const combo = e.target.closest('.model-combo, .model-combo-menu');
        if (!combo) closeModelMenu();
    });
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') closeModelMenu();
    });


    const applyAiModeUI = (mode) => {
        const isLocal = mode !== 'cloud';
        const keyRow = document.getElementById('ai_api_key_row');
        if (keyRow) keyRow.classList.toggle('hidden', isLocal);
        const urlInput = document.getElementById('ai_base_url_input');
        const modelInput = document.getElementById('ai_model_input');
        if (urlInput) urlInput.placeholder = (AI_PLACEHOLDERS[isLocal ? 'local' : 'cloud']).url;
        if (modelInput) modelInput.placeholder = (AI_PLACEHOLDERS[isLocal ? 'local' : 'cloud']).model;
        const hint = document.getElementById('ai_save_status');
        if (hint) hint.textContent = '';
    };
    window.applyAiModeUI = applyAiModeUI;

    document.getElementById('ai_mode_select')?.addEventListener('change', (e) => {
        applyAiModeUI(e.target.value);
    });

    // 实时保存:字段失焦即提交(与全应用一致);URL 格式校验失败不落盘并提示
    const commitAiConfig = async (validateUrl = false) => {
        const status = document.getElementById('ai_test_status');
        try {
            const mode = document.getElementById('ai_mode_select')?.value || 'local';
            const baseUrl = document.getElementById('ai_base_url_input')?.value.trim() || '';
            const model = document.getElementById('ai_model_input')?.value.trim() || '';
            const apiKey = mode === 'cloud'
                ? (document.getElementById('ai_api_key_input')?.value.trim() || '')
                : null;

            if (validateUrl && baseUrl && !/^https?:\/\//i.test(baseUrl)) {
                if (status) {
                    status.textContent = getMsg('msg_ai_invalid_url');
                    status.style.color = '#ff3b30';
                }
                return;
            }

            if (status) status.style.color = '';
            const res = await window.pywebview.api.save_ai_config(baseUrl, model, mode, apiKey);
            if (res && !res.ok && status) {
                status.textContent = `${getMsg('msg_ai_save_fail')} (${res.error || '?'})`;
                status.style.color = '#ff3b30';
            }
            // 模型/地址已变:累计计数按新模型分账重新展示
            refreshAiTokenUsage();
        } catch (error) {
            console.error('AI config commit failed', error);
        }
    };

    document.getElementById('ai_mode_select')?.addEventListener('change', (e) => {
        applyAiModeUI(e.target.value);
        commitAiConfig();
    });
    document.getElementById('ai_base_url_input')?.addEventListener('change', () => commitAiConfig(true));
    document.getElementById('ai_model_input')?.addEventListener('change', () => commitAiConfig());
    document.getElementById('ai_api_key_input')?.addEventListener('change', () => commitAiConfig());
    document.getElementById('ai_test_button')?.addEventListener('click', async () => {
        const status = document.getElementById('ai_test_status');
        const button = document.getElementById('ai_test_button');
        if (!window.pywebview || !button) return;
        button.disabled = true;
        if (status) status.textContent = '…';
        try {
            const res = await window.pywebview.api.test_ai_connection();
            if (status) status.textContent = res?.ok ? getMsg('ai_test_ok')
                : `${getMsg('ai_test_fail')} (${res?.error || 'unknown'})`;
        } catch (error) {
            if (status) status.textContent = `${getMsg('ai_test_fail')} (${error})`;
        } finally {
            button.disabled = false;
        }
        // 连接测试同样计费:刷新累计展示
        refreshAiTokenUsage();
    });

    // ---- 模型接入引导:开启 AI 辅助决策后模型尚未就绪时,把注意力聚到「模型接入」 ----
    const AI_GUIDE_ID = 'ai_model_guide';
    let aiGuideReposition = null;

    const isAiModelConfigured = () => {
        const mode = document.getElementById('ai_mode_select')?.value || 'local';
        const url = (document.getElementById('ai_base_url_input')?.value || '').trim();
        const model = (document.getElementById('ai_model_input')?.value || '').trim();
        const apiKey = (document.getElementById('ai_api_key_input')?.value || '').trim();
        if (!url || !model) return false;
        return mode !== 'cloud' || Boolean(apiKey);
    };

    const closeAiModelGuide = () => {
        document.getElementById(AI_GUIDE_ID)?.remove();
        if (aiGuideReposition) {
            window.removeEventListener('resize', aiGuideReposition);
            document.removeEventListener('scroll', aiGuideReposition, true);
            aiGuideReposition = null;
        }
    };

    // 整窗只留「模型接入」一块透明:四块 dim 围出洞口,目标区块不被任何遮罩覆盖
    const openAiModelGuide = () => {
        const target = document.getElementById('ai_model_group');
        if (!target) return;
        closeAiModelGuide();

        const layer = document.createElement('div');
        layer.id = AI_GUIDE_ID;
        layer.className = 'ai-guide-layer';
        layer.setAttribute('role', 'dialog');
        layer.setAttribute('aria-modal', 'true');
        layer.setAttribute('aria-labelledby', 'ai_guide_title');
        layer.innerHTML = [
            '<div class="ai-guide-dim" data-part="top"></div>',
            '<div class="ai-guide-dim" data-part="bottom"></div>',
            '<div class="ai-guide-dim" data-part="left"></div>',
            '<div class="ai-guide-dim" data-part="right"></div>',
            '<div class="ai-guide-ring"></div>',
            '<div class="ai-guide-tip"><h3 id="ai_guide_title"></h3><p id="ai_guide_desc"></p></div>',
            `<button type="button" class="ai-guide-close" aria-label="${getMsg('btn_close')}">`,
            '<svg aria-hidden="true" focusable="false"><use href="#i-close"/></svg>',
            '</button>',
        ].join('');
        document.body.appendChild(layer);
        layer.querySelector('#ai_guide_title').textContent = getMsg('ai_guide_title');
        layer.querySelector('#ai_guide_desc').textContent = getMsg('ai_guide_desc');
        layer.querySelector('.ai-guide-close').addEventListener('click', closeAiModelGuide);

        const PAD = 8;
        const dims = ['top', 'bottom', 'left', 'right'].reduce((acc, part) => {
            acc[part] = layer.querySelector(`[data-part="${part}"]`);
            return acc;
        }, {});
        const ring = layer.querySelector('.ai-guide-ring');
        const tip = layer.querySelector('.ai-guide-tip');

        aiGuideReposition = () => {
            const rect = target.getBoundingClientRect();
            const vw = window.innerWidth;
            const vh = window.innerHeight;
            const x1 = Math.max(0, rect.left - PAD);
            const y1 = Math.max(0, rect.top - PAD);
            const x2 = Math.min(vw, rect.right + PAD);
            const y2 = Math.min(vh, rect.bottom + PAD);
            const place = (el, left, top, width, height) => {
                el.style.left = `${left}px`;
                el.style.top = `${top}px`;
                el.style.width = `${Math.max(0, width)}px`;
                el.style.height = `${Math.max(0, height)}px`;
            };
            place(dims.top, 0, 0, vw, y1);
            place(dims.bottom, 0, y2, vw, vh - y2);
            place(dims.left, 0, y1, x1, y2 - y1);
            place(dims.right, x2, y1, vw - x2, y2 - y1);
            place(ring, x1, y1, x2 - x1, y2 - y1);

            // 引导文字贴在洞口上方;上方空间不够就落到下方,始终不出窗口
            const tipWidth = Math.min(380, vw - 40);
            const tipLeft = Math.min(Math.max(16, x1), Math.max(16, vw - tipWidth - 16));
            const above = y1 > 170;
            tip.style.width = `${tipWidth}px`;
            tip.style.left = `${tipLeft}px`;
            tip.style.top = `${above ? y1 - 12 : y2 + 12}px`;
            tip.style.transform = above ? 'translateY(-100%)' : 'none';
        };
        aiGuideReposition();
        window.addEventListener('resize', aiGuideReposition);
        document.addEventListener('scroll', aiGuideReposition, true);

        // 焦点真正落到模型接入:滚动到可见 + 定位到首处待填字段
        target.scrollIntoView({ block: 'center', behavior: 'smooth' });
        const firstEmpty = ['ai_base_url_input', 'ai_model_input', 'ai_api_key_input']
            .map((id) => document.getElementById(id))
            .find((el) => el && !el.value.trim() && !el.closest('.hidden'));
        (firstEmpty || document.getElementById('ai_mode_select'))?.focus({ preventScroll: true });
        setTimeout(aiGuideReposition, 340); // 等平滑滚动结束再重算洞口
    };
    window.openAiModelGuide = openAiModelGuide;
    window.closeAiModelGuide = closeAiModelGuide;

    // ---- token 累计消耗:按模型分账,切换模型各计各的 ----
    const renderAiTokenUsage = (data) => {
        const summary = document.getElementById('ai_token_summary');
        if (!summary) return;
        const model = String(data?.model || '').trim();
        const usage = (data && data.usage) || {};
        const entry = model ? usage[model] : null;
        const hasEntry = !!entry && (Number(entry.tokens) > 0 || Number(entry.requests) > 0);

        if (!model) summary.textContent = getMsg('ai_token_no_model');
        else if (!hasEntry) summary.textContent = getMsg('ai_token_empty');
        else {
            let text = formatMsg('ai_token_summary',
                Number(entry.tokens || 0).toLocaleString(), Number(entry.requests || 0));
            // 用过多个模型时附一行总计,便于估算整体开销
            if (Object.keys(usage).length > 1 && Number(data.total?.tokens) > 0) {
                text += ' · ' + formatMsg('ai_token_total', Number(data.total.tokens).toLocaleString());
            }
            summary.textContent = text;
        }

        summary.dataset.model = model;
        summary.title = Object.keys(usage).length
            ? Object.entries(usage).map(([name, item]) =>
                `${name}: ${Number(item.tokens || 0).toLocaleString()} tokens / ${item.requests || 0}`).join('\n')
            : '';
        const resetBtn = document.getElementById('ai_token_reset');
        if (resetBtn) resetBtn.disabled = !hasEntry;
    };

    const refreshAiTokenUsage = async () => {
        if (!window.pywebview?.api?.get_ai_token_usage) return;
        try {
            renderAiTokenUsage(await window.pywebview.api.get_ai_token_usage());
        } catch (error) { console.error('AI token usage refresh failed', error); }
    };
    window.refreshAiTokenUsage = refreshAiTokenUsage;

    document.getElementById('ai_token_reset')?.addEventListener('click', async () => {
        if (!window.pywebview?.api?.reset_ai_token_usage) return;
        const model = (document.getElementById('ai_token_summary')?.dataset.model || '').trim();
        const scope = model || getMsg('ai_token_no_model');
        const ok = await window.pywebview.api.show_confirm(getMsg('title_prompt'),
            formatMsg('ai_token_reset_confirm', scope));
        if (!ok) return;
        try {
            const result = await window.pywebview.api.reset_ai_token_usage(model);
            if (result && result.ok === false) return;
            renderAiTokenUsage(result);
            window.pywebview.api.show_alert(getMsg('title_prompt'), getMsg('ai_token_reset_done'), 'info');
        } catch (error) { console.error('AI token reset failed', error); }
    });

    // AI 页可见时每 5s 轻量轮询:拦截弹窗在后台分析也会产生消耗
    let aiTokenTimer = null;
    const scheduleAiTokenRefresh = () => {
        clearTimeout(aiTokenTimer);
        aiTokenTimer = setTimeout(async () => {
            if (document.getElementById('ai_window')?.classList.contains('active') && !document.hidden) {
                await refreshAiTokenUsage();
            }
            scheduleAiTokenRefresh();
        }, 5000);
    };
    scheduleAiTokenRefresh();
    
    // 提权说明弹窗:文案由后端按界面语言成形后注入,点击经桥回传
    window.showElevationPrompt = (p) => {
        if (!p || document.getElementById('elevation_modal')) return;
        const wrap = document.createElement('div');
        wrap.id = 'elevation_modal';
        wrap.className = 'modal-overlay';
        wrap.innerHTML = `<div class="modal-box elevation-box">`
            + `<h2>${p.title || ''}</h2>`
            + `<p class="elevation-body">${p.body || ''}</p>`
            + `<label class="elevation-remember"><input type="checkbox" id="elevation_remember" ${p.checked ? 'checked' : ''}><span>${p.remember || ''}</span></label>`
            + `<div class="elevation-actions">`
            + `<button type="button" class="action-btn modern-btn" id="elevation_later">${p.cancel || ''}</button>`
            + `<button type="button" class="action-btn modern-btn" id="elevation_continue">${p.ok || ''}</button>`
            + `</div></div>`;
        document.body.appendChild(wrap);
        const respond = (ok) => {
            const checked = wrap.querySelector('#elevation_remember')?.checked ?? true;
            wrap.remove();
            window.pywebview?.api.elevation_prompt_response(ok, checked);
        };
        wrap.querySelector('#elevation_continue').addEventListener('click', () => respond(true));
        wrap.querySelector('#elevation_later').addEventListener('click', () => respond(false));
    };

    document.querySelectorAll('#scan_mode_group [data-scan]').forEach((btn) => {
        btn.addEventListener('click', () => {
            if (!appState.scanning) triggerScan(btn.dataset.scan);
        });
    });

    document.querySelectorAll('#scan_action_group [data-virus-action]').forEach((btn) => {
        btn.addEventListener('click', () => handleVirusActions(btn.dataset.virusAction));
    });

    const applyToggle = async (key, checked, toggle) => {
        let failed = false;
        toggle.dataset.pending = '1';
        toggle.disabled = true;
        syncInteractiveTimeoutState();
        try {
            const result = await window.pywebview.api.update_config(key, checked);
            if (result !== undefined && result !== null) toggle.checked = result;
            failed = toggle.checked !== checked;
            if (appState.configCache) {
                appState.configCache[key] = toggle.checked;
                updateProtectionLights(appState.configCache);
            }
        } catch { toggle.checked = !checked; failed = true; }
        finally {
            delete toggle.dataset.pending;
            toggle.disabled = false;
            syncInteractiveTimeoutState();
        }
        if (key === 'context_switch' || key === 'classic_menu_switch') await window.refreshContextMenuStatus();
        if (key === 'context_switch' && failed) {
            try { await window.pywebview.api.show_alert(getMsg('title_error'), getMsg('msg_context_menu_failed'), 'error'); } catch {}
        }
        if (key === 'driver_switch' && failed) {
            try { await window.pywebview.api.show_alert(getMsg('title_error'), getMsg('msg_driver_switch_failed'), 'error'); } catch {}
        }
    };

    document.querySelectorAll('.toggle-switch input').forEach((toggle, index) => {
        toggle.addEventListener('change', async (e) => {

            const key = toggle.dataset.configKey;
            if (!window.pywebview || !key) return;

            if (key === 'ai_assist_switch') {
                if (!e.target.checked) { applyToggle(key, false, toggle); return; }
                window.pywebview.api.show_confirm(getMsg("title_prompt"), getMsg("msg_ai_assist_risk")).then(ok => {
                    if (!ok) { toggle.checked = false; return; }
                    applyToggle(key, true, toggle);
                    // 已确认开启,但模型还没接上:把注意力导到「模型接入」,否则开了也分析不了
                    if (!isAiModelConfigured()) openAiModelGuide();
                });
                return;
            }

            if (key === 'classic_menu_switch') {
                if (!e.target.checked) { applyToggle(key, false, toggle); return; }
                window.pywebview.api.show_confirm(getMsg("title_prompt"), getMsg("msg_classic_menu_confirm")).then(ok => {
                    if (ok) applyToggle(key, true, toggle);
                    else toggle.checked = false;
                });
                return;
            }

            await applyToggle(key, e.target.checked, toggle);
        });
    });

    let shredderBusy = false;

    const refreshShredder = async (action = 'list', selected = []) => {
        const api = window.pywebview?.api;
        if (!api || shredderBusy) return;
        shredderBusy = true;
        const page = document.getElementById('shredder_window');
        page.setAttribute('aria-busy', 'true');
        try {
            const result = await api.manage_shredder(action, selected);
            if (!result || result.cancelled || result.busy) return;
            if (result.items) {
                renderDataGrid('#shredder_window', result.items, cols.shredder, 'id', false);
            }
            if (result.failure_count || ['shred', 'unlock'].includes(action)) {
                const summary = getMsg('shredder_result')
                    .replace('{done}', result.completed).replace('{failed}', result.failure_count);
                const failures = result.failures.slice(0, 5);
                const diagnostic = key => dict[appState.lang]?.[key] ?? dict.english_switch[key];
                const details = failures.map(item => {
                    const stageKey = {
                        add: 'shredder_stage_add', open: 'shredder_stage_open',
                        streams: 'shredder_stage_streams', overwrite: 'shredder_stage_overwrite',
                        delete: 'shredder_stage_delete', unlock: 'btn_unlock_item'
                    }[item.stage];
                    const stage = stageKey ? diagnostic(stageKey) : '';
                    const hint = item.winerror === 5 ? diagnostic('shredder_access_denied') :
                        [32, 33, 1224].includes(item.winerror) ? diagnostic('shredder_file_busy') : '';
                    const partial = item.overwriting ? diagnostic('shredder_partial') : '';
                    const restore = item.restore_error ?
                        diagnostic('shredder_restore_failed').replace('{error}', item.restore_error) : '';
                    const message = item.file_changed ? diagnostic('shredder_file_changed') : item.message;
                    return [item.path, [stage, message].filter(Boolean).join(' - '), hint, partial, restore]
                        .filter(Boolean).join('\n');
                });
                if (result.failure_count > failures.length) {
                    details.push(diagnostic('shredder_more_failures').replace('{count}', result.failure_count - failures.length));
                }
                await api.show_alert(getMsg('manage_shredder'), [summary, ...details].join('\n\n'),
                    result.failure_count ? 'warning' : 'info');
            }
        } catch (error) {
            console.error('File shredder operation failed', error);
            await api.show_alert(getMsg('manage_shredder'), getMsg('shredder_error'), 'warning');
        } finally {
            page.removeAttribute('aria-busy');
            shredderBusy = false;
        }
    };

    document.getElementById('shredder_select')?.addEventListener('change', async (e) => {
        const action = e.target.value;
        if (action === 'none' || shredderBusy || !window.pywebview) {
            updateCustomSelectUI('shredder_select', 'none');
            return;
        }

        const selected = getCheckedValues('#shredder_window');
        if (!['add_file', 'add_path'].includes(action) &&
            !requireCheckedItems('shredder_select', selected.length)) return;
        updateCustomSelectUI('shredder_select', 'none');
        if (action === 'view' && selected.length > 1 && !await window.pywebview.api.show_confirm(
            getMsg('title_prompt'), getMsg('msg_view_items_confirm')
        )) return;
        await refreshShredder(action, selected);
    });

    const viewSelectedItems = async (paths, selectedCount) => {
        try {
            if (selectedCount > 1 && !await window.pywebview.api.show_confirm(
                getMsg("title_prompt"), getMsg("msg_view_items_confirm")
            )) return;
            paths.forEach(path => window.pywebview.api.open_file_location(path));
        } catch (error) {
            console.error('Failed to view selected items:', error);
        }
    };

    document.getElementById('taskmgr_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        const checkedCbs = document.querySelectorAll('#taskmgr_window .manage-list-item input[type="checkbox"]:checked');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('taskmgr_select', checkedCbs.length)) return;

        if (val === 'view') {
            const paths = Array.from(checkedCbs).map(cb => cb.dataset.path).filter(p => p && p !== "path_unknown");
            viewSelectedItems(paths, checkedCbs.length);
        } else if (val === 'end') {
            window.pywebview.api.show_confirm(getMsg("msg_end_proc_title"), getMsg("msg_end_proc_confirm")).then(res => {
                if (res) Promise.all(Array.from(checkedCbs).map(cb => window.pywebview.api.kill_process(Number(cb.value), cb.dataset.created))).then(() => fetchProcs());
            });
        } else if (val === 'quarantine' || val === 'whitelist') {
            const paths = Array.from(checkedCbs).map(cb => cb.dataset.path).filter(p => p && p !== "path_unknown");
            if (paths.length > 0) {
                const listKey = val === 'quarantine' ? 'quarantine' : 'white_list';
                window.pywebview.api.manage_named_list(listKey, paths, 'add').then(() => {
                    Promise.all(Array.from(checkedCbs).map(cb => window.pywebview.api.kill_process(Number(cb.value), cb.dataset.created))).then(() => fetchProcs());
                });
            }
        }
        updateCustomSelectUI('taskmgr_select', 'none');
    });

    document.getElementById('netmon_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        const checkedCbs = document.querySelectorAll('#netmon_window .manage-list-item input[type="checkbox"]:checked');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('netmon_select', checkedCbs.length)) return;

        if (val === 'view') {
            const paths = Array.from(checkedCbs).map(cb => cb.dataset.path).filter(p => p && p !== "path_unknown");
            viewSelectedItems(paths, checkedCbs.length);
        } else if (val === 'end') {
            window.pywebview.api.show_confirm(getMsg("msg_end_proc_title"), getMsg("msg_end_proc_confirm")).then(res => {
                if (res) Promise.all(Array.from(checkedCbs).map(cb => window.pywebview.api.kill_process(Number(cb.value), cb.dataset.created))).then(() => fetchNetmon());
            });
        }
        updateCustomSelectUI('netmon_select', 'none');
    });

    document.getElementById('startup_select')?.addEventListener('change', async (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#startup_window');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('startup_select', checked.length)) return;
        updateCustomSelectUI('startup_select', 'none');
        try {
            await window.pywebview.api.manage_startup(checked, val);
        } catch (error) {
            console.error('Startup item action failed:', error);
        } finally {
            await fetchStartup();
        }
    });

    document.getElementById('junk_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#junk_window');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('junk_select', checked.length)) return;

        if (val === 'view') {
            viewSelectedItems(checked, checked.length);
        } else if (val === 'delete') {
            window.pywebview.api.clean_system_junk(checked).then(size => {
                window.pywebview.api.show_alert(getMsg("title_prompt"), `${getMsg("msg_cleaned")}${formatSize(size)}`, "info");
                appState.junkList = appState.junkList.filter(item => !checked.includes(item.path));
                renderDataGrid('#junk_window', appState.junkList, cols.junk, 'path', true);
            });
        }
        updateCustomSelectUI('junk_select', 'none');
    });

    document.getElementById('repair_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        if (val === 'repair') {
            const checked = getCheckedValues('#repair_window');
            if (window.pywebview && requireCheckedItems('repair_select', checked.length)) {
                window.pywebview.api.execute_system_repair(checked).then(applied => {
                    if (applied) return fetchRepair();
                }).catch(error => console.error('PYAS system repair:', error));
            }
        }
        updateCustomSelectUI('repair_select', 'none');
    });

    ['whitelist_window', 'quarantine_window', 'popup_window', 'custom_protect_window'].forEach(id => {
        const listKeyMap = {
            'popup_window': 'block_list',
            'custom_protect_window': 'custom_rule',
            'whitelist_window': 'white_list',
            'quarantine_window': 'quarantine'
        };
        const listKey = listKeyMap[id];
        const selectId = id.replace('_window', '_select');

        document.getElementById(selectId)?.addEventListener('change', (e) => {
            const val = e.target.value;
            if (!window.pywebview) return;

            if (val === 'add') {
                if (id === 'popup_window') {
                    const select = document.getElementById(selectId);
                    if (select.dataset.capturing === 'true') return;
                    select.dataset.capturing = 'true';
                    const triggerText = select.nextElementSibling?.querySelector('.custom-select-text');
                    const originalI18n = triggerText?.getAttribute('data-i18n');
                    const originalText = triggerText?.textContent;
                    if (triggerText) {
                        triggerText.setAttribute('data-i18n', 'msg_click_target');
                        triggerText.textContent = getMsg('msg_click_target');
                    }
                    let failureMessage = 'popup_capture_failed';
                    Promise.resolve().then(() => window.pywebview.api.capture_popup_window()).then(async rule => {
                        if (rule?.error) throw new Error(rule.error);
                        if (!rule) return;
                        failureMessage = 'popup_add_failed';
                        const ok = await window.pywebview.api.add_popup_rule(rule);
                        if (!ok) throw new Error('Popup rule was not saved');
                        await refreshConfigLists();
                    }).catch(error => {
                        console.error('Popup capture/add failed', error);
                        return window.pywebview.api.show_alert(getMsg('title_prompt'), getMsg(failureMessage), 'warning');
                    }).catch(error => console.error('Popup error notification failed', error)).finally(() => {
                        select.dataset.capturing = 'false';
                        if (triggerText) {
                            triggerText.setAttribute('data-i18n', originalI18n || 'btn_select');
                            triggerText.textContent = originalText;
                        }
                        updateCustomSelectUI(selectId, 'none');
                    });
                    return;
                } else {
                    const fTypes = id === 'custom_protect_window' ? ['JSON Files (*.json)'] : null;
                    const currentListKey = id === 'custom_protect_window' ? 'custom_rule' : listKey;
                    window.pywebview.api.select_files(fTypes).then(files => {
                        if (files?.length > 0) window.pywebview.api.manage_named_list(currentListKey, files, 'add').then(refreshConfigLists);
                    });
                }
            } else if (val === 'add_file') {
                const fTypes = id === 'custom_protect_window' ? ['JSON Files (*.json)'] : null;
                const currentListKey = id === 'custom_protect_window' ? 'custom_rule' : listKey;
                window.pywebview.api.select_files(fTypes).then(files => {
                    if (files?.length > 0) window.pywebview.api.manage_named_list(currentListKey, files, 'add').then(refreshConfigLists);
                });
            } else if (val === 'add_path') {
                window.pywebview.api.select_folder().then(folder => {
                    if (folder?.length > 0) window.pywebview.api.manage_named_list(listKey, folder, 'add').then(refreshConfigLists);
                });
            } else if (val === 'extract') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    window.pywebview.api.extract_list_items(listKey, checked).then(success => {
                        if (success) window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_extract_success"), "info");
                    });
                }
            } else if (val === 'remove') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    const remove = id === 'popup_window' ? window.pywebview.api.remove_popup_rules(checked) : window.pywebview.api.remove_list_items(listKey, checked);
                    remove.then(refreshConfigLists);
                }
            } else if (val === 'quarantine' || val === 'whitelist') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    const targetKey = val === 'quarantine' ? 'quarantine' : 'white_list';
                    window.pywebview.api.manage_named_list(targetKey, checked, 'add').then(() => refreshConfigLists());
                }
            }
            updateCustomSelectUI(selectId, 'none');
        });
    });

    document.getElementById('release_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        if (!window.pywebview) return updateCustomSelectUI('release_select', 'none');

        const refresh = () => window.pywebview.api.list_release_records().then(data => {
            renderDataGrid('#release_window', buildReleaseRows(data), cols.release, 'value', false);
        });

        if (val === 'remove') {
            const checked = getCheckedValues('#release_window');
            if (checked.length === 0) return updateCustomSelectUI('release_select', 'none');
            // 行 value 用单字母前缀(p:/s:)保持紧凑;后端 API 契约是 permanent/suppress
            const kindOf = { p: 'permanent', s: 'suppress' };
            Promise.all(checked.map(v => {
                const sep = v.indexOf(':');
                return window.pywebview.api.delete_release_record(kindOf[v.slice(0, sep)], v.slice(sep + 1));
            })).then(refresh).then(() => updateCustomSelectUI('release_select', 'none'));
        } else if (val === 'clear') {
            window.pywebview.api.show_confirm(getMsg('title_prompt'), getMsg('msg_clear_release_confirm')).then(ok => {
                if (ok) window.pywebview.api.clear_release_records().then(refresh);
            }).finally(() => updateCustomSelectUI('release_select', 'none'));
        } else {
            updateCustomSelectUI('release_select', 'none');
        }
    });

    document.getElementById('log_export_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#log_export_window');
        if (val === 'export') {
            if (checked.length === 0) {
                window.pywebview?.api.show_alert(getMsg("title_prompt"), getMsg("msg_sel_log_export"), "warning");
            } else {
                window.pywebview?.api.export_logs(checked).then(res => res && window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_export_success"), "info"));
            }
        } else if (val === 'delete') {
            if (checked.length > 0 && window.pywebview) {
                window.pywebview.api.show_confirm(getMsg("title_prompt"), getMsg("msg_del_log_confirm")).then(res => {
                    if (res) window.pywebview.api.clear_logs(checked).then(() => {
                        window.pywebview.api.get_logs().then(logs => renderDataGrid('#log_export_window', logs.reverse().map(log => ({ time_str: `[${log.time_str}]`, level: log.level, action: log.action, source: log.source || '-', id: log.id })), cols.log, 'id', true));
                        window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_log_deleted"), "info");
                    });
                });
            }
        }
        updateCustomSelectUI('log_export_select', 'none');
    });

    // 窗口状态过渡:尺寸由原生窗口瞬间改完后,内容再「落定」一次。
    // 返回本次动画的可等待时长,最小化要等这段走完再真正收窗(否则内容直接消失)。
    const WINDOW_ANIM_MS = { grow: 200, shrink: 160 };
    let windowAnimTimer = 0;
    const playWindowAnimation = (kind) => {
        const app = document.querySelector('.app-container');
        if (!app) return 0;
        app.classList.remove('win-anim-grow', 'win-anim-shrink');
        void app.offsetWidth;   // 强制回流,连点同一按钮也能重播
        app.classList.add(kind === 'shrink' ? 'win-anim-shrink' : 'win-anim-grow');
        const duration = WINDOW_ANIM_MS[kind === 'shrink' ? 'shrink' : 'grow'];
        window.clearTimeout(windowAnimTimer);
        // 动画一结束就摘类(留 140ms 余量),否则残留的类会让下一次点击不重播
        windowAnimTimer = window.setTimeout(
            () => app.classList.remove('win-anim-grow', 'win-anim-shrink'), duration + 140);
        return duration;
    };
    window.playWindowAnimation = playWindowAnimation;
    window.switchPage = switchPage;

    // 兜底:最小化会立刻把页面置为 hidden,定时器可能被节流,万一没跑到,
    // 残留的 win-anim-shrink 会把内容按 fill-mode:both 钉在 opacity:0 ——
    // 从托盘还原时就是一片空白。重新可见时无条件清掉。
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            document.querySelector('.app-container')?.classList.remove('win-anim-grow', 'win-anim-shrink');
        }
    });

    // 拖动仍然由 pywebview 的 .pywebview-drag-region 负责(改走 WM_NCLBUTTONDOWN 的
    // 原生移动循环在 WebView2 上试过:窗口完全拖不动,已回退),但把它每个 mousemove
    // 一次的「JS → 宿主 → SetWindowPos」压到每帧最多一次:
    //   原来一个 mousemove 就排一次跨进程调用,高刷屏/机器忙时会积压 ——
    //   队列越拖越长,窗口落后于光标、一跳一跳的,体感就是掉帧。
    // 这里只保留「最后一帧的位置」,中间的直接丢弃,永远不排队。
    // 授权应用期遮罩:UAC 允许到提权窗口接管之间有数秒空窗(Python 侧
    // 提交策略 + 等待旧实例退出),窗口无变化会被当成假死(2026-12-20
    // 反馈)。Python 侧经 document 事件驱动;窗口关闭时随窗口一起销毁。
    let policyApplyOverlay = null;

    const showPolicyApplyOverlay = () => {
        if (policyApplyOverlay) return;
        policyApplyOverlay = document.createElement('div');
        policyApplyOverlay.id = 'policy-apply-overlay';
        policyApplyOverlay.setAttribute('role', 'status');
        policyApplyOverlay.innerHTML =
            '<div class="policy-apply-box">' +
            '<svg class="policy-apply-icon" aria-hidden="true" focusable="false"><use href="#i-shield-pulse"/></svg>' +
            '<h3 class="policy-apply-title">' + escapeHtml(getMsg('policy_apply_overlay_title')) + '</h3>' +
            '<svg class="spinner" aria-hidden="true" focusable="false"><use href="#i-spinner"/></svg>' +
            '<p class="policy-apply-text">' + escapeHtml(getMsg('policy_apply_overlay_text')) + '</p>' +
            '</div>';
        document.body.appendChild(policyApplyOverlay);
    };

    const hidePolicyApplyOverlay = () => {
        policyApplyOverlay?.remove();
        policyApplyOverlay = null;
    };

    document.addEventListener('pyas-policy-applying', showPolicyApplyOverlay);
    document.addEventListener('pyas-policy-applied', hidePolicyApplyOverlay);

    const coalesceWindowMoves = () => {
        const bridge = window.pywebview;
        if (!bridge || typeof bridge._jsApiCallback !== 'function' || bridge.__pyasMoveCoalesced) return;
        const original = bridge._jsApiCallback;
        let pending = null;
        let scheduled = false;
        bridge._jsApiCallback = function (name, params, id) {
            if (name !== 'pywebviewMoveWindow') return original.call(this, name, params, id);
            pending = { params: params, id: id };
            if (scheduled) return undefined;
            scheduled = true;
            window.requestAnimationFrame(() => {
                scheduled = false;
                const next = pending;
                pending = null;
                if (next) original.call(bridge, 'pywebviewMoveWindow', next.params, next.id);
            });
            return undefined;
        };
        bridge.__pyasMoveCoalesced = true;
    };
    coalesceWindowMoves();
    window.addEventListener('pywebviewready', coalesceWindowMoves);

    // 边缘缩放:自己算几何,每帧最多一次 SetWindowPos。
    // 系统模态循环(WM_NCLBUTTONDOWN)在 WebView2 子窗上不生效,所以改成显式摆窗口。
    // 关键约束:一帧只发一次,且只发改动过的轴 —— 早期版本每帧调 pywebview.resize()
    // 走 WinForms 尺寸协商,才导致拖动发涩。
    const MIN_W = 720;
    const MIN_H = 560;

    // 缩放层必须在最上层:DOM 顺序 + z-index 都可能被别的层盖住,
    // 直接把整层挪到 body 末尾,保证它在所有内容之上。
    const resizeLayer = document.querySelector('.resize-layer');

    if (resizeLayer && resizeLayer.parentElement !== document.body) {
        document.body.appendChild(resizeLayer);
    }

    // 诊断 HUD:拖动时在左下角显示一行状态。
    // 之所以做成屏上可见而不是只打日志 —— 日志链路过长(级别/过滤/落盘),
    // 排查时先要能确认 JS 到底有没有跑到这里。
    let resizeHud = null;
    let hudTimer = 0;

    // 默认不显示:只在 localStorage 里把 pyas.resizeDebug 设成 1 时才出现,
    // 免得正常拖动时左下角总闪一行黑字。
    const RESIZE_DEBUG = (() => {
        try {
            return localStorage.getItem('pyas.resizeDebug') === '1';
        } catch (_) {
            return false;
        }
    })();

    const showResizeHud = (text) => {
        if (!RESIZE_DEBUG) return;

        if (!resizeHud) {
            resizeHud = document.createElement('div');
            resizeHud.id = 'resize-hud';
            resizeHud.style.cssText = [
                'position:fixed', 'left:10px', 'bottom:10px', 'z-index:2147483647',
                'max-width:60vw', 'padding:4px 8px', 'border-radius:6px',
                'background:rgba(0,0,0,.78)', 'color:#fff', 'font:12px/1.4 monospace',
                'pointer-events:none', 'opacity:0', 'transition:opacity .15s',
            ].join(';');
            document.body.appendChild(resizeHud);
        }

        resizeHud.textContent = String(text);
        resizeHud.style.opacity = '1';
        clearTimeout(hudTimer);
        hudTimer = setTimeout(() => { resizeHud.style.opacity = '0'; }, 4000);
    };

    const logResize = (message) => {
        showResizeHud(message);

        try {
            window.pywebview?.api?.resize_debug?.(String(message));
        } catch (_) { /* 诊断失败不影响功能 */ }
    };

    window.addEventListener('pywebviewready', () => {
        const api = window.pywebview?.api || {};
        logResize('bridge ready window_rect=' + (typeof api.window_rect)
            + ' set_window_rect=' + (typeof api.set_window_rect));
    });

    document.querySelectorAll('.resize-edge').forEach((edge) => {
        edge.addEventListener('pointerdown', (event) => {
            logResize('down ' + edge.dataset.dir + ' set=' + (typeof window.pywebview?.api?.set_window_rect) + ' native=' + (typeof window.pywebview?.api?.begin_window_resize));
            if (event.button !== 0) return;

            const bridge = window.pywebview?.api;

            // 几何直接用浏览器自己的坐标:WebView2 的 screenX/outerWidth 就是顶层窗口的位置与尺寸,
            // 这样不再依赖桥上的 window_rect(它缺失时整条链路会静默返回)。
            const canResize = typeof bridge?.set_window_rect === 'function';
            const canNative = typeof bridge?.begin_window_resize === 'function';

            if (!canResize && !canNative) {
                logResize('no resize api: set_window_rect=' + typeof bridge?.set_window_rect
                    + ' begin_window_resize=' + typeof bridge?.begin_window_resize);
                return;
            }

            event.preventDefault();

            if (!canResize) {
                // 兜底:交给系统模态缩放循环(有的环境里那条路才通)
                bridge.begin_window_resize(edge.dataset.dir);
                return;
            }

            const dir = edge.dataset.dir;
            const startX = event.screenX;
            const startY = event.screenY;
            let frame = 0;
            let pending = null;
            let rect = null;

            const flush = () => {
                frame = 0;

                if (!rect || !pending) return;

                const target = pending;
                pending = null;

                Promise.resolve(bridge.set_window_rect(target[0], target[1], target[2], target[3]))
                    .then((ok) => showResizeHud('set ' + target.join(',') + ' -> ' + ok))
                    .catch((err) => showResizeHud('set failed: ' + (err && err.message)));
            };

            const stop = () => {
                window.removeEventListener('pointermove', onMove);
                window.removeEventListener('pointerup', stop);
                window.removeEventListener('pointercancel', stop);

                if (frame) cancelAnimationFrame(frame);
                frame = 0;
                flush();
                rect = null;
            };

            const onMove = (moveEvent) => {
                if (!rect) return;

                const dx = moveEvent.screenX - startX;
                const dy = moveEvent.screenY - startY;
                let [left, top, right, bottom] = rect;

                if (dir.includes('w')) left = rect[0] + dx;
                if (dir.includes('e')) right = rect[2] + dx;
                if (dir.includes('n')) top = rect[1] + dy;
                if (dir.includes('s')) bottom = rect[3] + dy;

                // 最小尺寸:拖动超出时贴住边界,而不是让窗口被夹小
                if (right - left < MIN_W) {
                    if (dir.includes('w')) left = right - MIN_W; else right = left + MIN_W;
                }

                if (bottom - top < MIN_H) {
                    if (dir.includes('n')) top = bottom - MIN_H; else bottom = top + MIN_H;
                }

                pending = [Math.round(left), Math.round(top), Math.round(right - left), Math.round(bottom - top)];

                if (!frame) frame = requestAnimationFrame(flush);
            };

            rect = [
                Math.round(window.screenX),
                Math.round(window.screenY),
                Math.round(window.screenX + window.outerWidth),
                Math.round(window.screenY + window.outerHeight),
            ];
            logResize('start ' + dir + ' rect=' + rect.join(','));

            window.addEventListener('pointermove', onMove);
            window.addEventListener('pointerup', stop);
            window.addEventListener('pointercancel', stop);
        });
    });

    // 双击边缘不该触发最大化(系统窗口惯例),挡掉冒泡即可
    document.querySelectorAll('.resize-edge').forEach((edge) => {
        edge.addEventListener('dblclick', (event) => event.stopPropagation());
    });
    // 系统开着动画时交给 DWM(和资源管理器同一套时长/缓动);关着才用我们自己的,
    // 否则会变成硬切。
    let useSystemAnimation = false;

    const probeSystemAnimation = () => {
        if (typeof window.pywebview?.api?.system_animation_enabled !== 'function') return;

        Promise.resolve(window.pywebview.api.system_animation_enabled())
            .then((enabled) => { useSystemAnimation = !!enabled; })
            .catch(() => {});
    };

    // 首帧时桥可能还没注入,等 pywebviewready 再补一次
    probeSystemAnimation();
    window.addEventListener('pywebviewready', probeSystemAnimation);
    // 行内详情:双击一行展开完整信息。
    // 行的单击已经用于勾选,所以详情不能挂在 click 上;双击是空着的交互,
    // 而且桌面应用里「双击看详情」不需要教。
    const closeRowDetail = () => {
        document.querySelectorAll('.manage-list .row-detail').forEach(el => el.remove());
    };

    document.addEventListener('dblclick', (event) => {
        const row = event.target.closest?.('.manage-list-item');

        if (!row || !row.querySelector('.manage-list-item-content')) return;

        // 表头/空态等伪行没有 checkbox 与列内容,直接忽略
        const checkbox = row.querySelector('input[type="checkbox"]');

        if (!checkbox) return;

        const alreadyOpen = row.nextElementSibling?.classList.contains('row-detail');

        closeRowDetail();

        if (alreadyOpen) return;

        const list = row.closest('.manage-list');
        const widget = list?.closest('.manage-widget');
        const headers = [...(widget?.querySelectorAll('.manage-list-header .col-header .header-text') || [])]
            .map(el => el.textContent.trim());
        const cols = [...row.querySelectorAll('.row-col')];

        const rows = cols.map((col, index) => {
            const label = headers[index] || ('#' + (index + 1));
            const value = col.getAttribute('title') || col.textContent.trim();
            return `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`;
        });

        const path = checkbox.getAttribute('data-path') || '';

        if (path) {
            rows.push(`<dt>${escapeHtml(getMsg('row_detail_path'))}</dt>`
                + `<dd class="row-detail-path">${escapeHtml(path)}</dd>`);
        }

        if (!rows.length) return;

        const detail = document.createElement('li');
        detail.className = 'row-detail';
        detail.innerHTML = `<dl>${rows.join('')}</dl>`;
        row.after(detail);
    });

    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') closeRowDetail();
    });

    document.getElementById('minimize_button')?.addEventListener('click', () => {
        const bridge = window.pywebview?.api;

        if (!bridge) return;

        if (useSystemAnimation) { bridge.minimize(); return; }

        const delay = playWindowAnimation('shrink');

        // 动画没跑起来(拿不到 .app-container)时 delay 为 0,直接收窗
        if (!delay) { bridge.minimize(); return; }
        window.setTimeout(() => bridge.minimize(), delay);
    });

    const applyMaximizeIcon = (maximized) => {
        document.getElementById('icon_maximize')?.classList.toggle('hidden', !!maximized);
        document.getElementById('icon_restore')?.classList.toggle('hidden', !maximized);
        refreshIconButtonLabels();
    };
    // 原生路径(系统菜单 / Alt+Space / 快捷键)会直接调这个函数同步图标,
    // 顺手补一次落定动画,免得只有按钮点击有过渡、其它入口还是硬切
    window.syncMaximizeIcon = (maximized) => {
        applyMaximizeIcon(maximized);
        if (!useSystemAnimation) playWindowAnimation('grow');
    };

    document.getElementById('maximize_button')?.addEventListener('click', () => {
        window.pywebview?.api.toggle_maximize()
            .then(state => { applyMaximizeIcon(!!state); if (!useSystemAnimation) playWindowAnimation('grow'); })
            .catch(() => {});
    });
    document.getElementById('close_button')?.addEventListener('click', () => window.pywebview?.api.hide_window());

    // 字母徽标(图标加载失败或本身没有方形图标时使用)
    const agentBadge = (letter, color) =>
        `<svg class="ai-chip-logo ai-chip-badge" viewBox="0 0 16 16" aria-hidden="true">` +
        `<rect width="16" height="16" rx="4" fill="${color || '#888'}"/>` +
        `<text x="8" y="11.5" text-anchor="middle" font-size="9" font-weight="700" fill="#fff" font-family="inherit">${letter || '?'}</text></svg>`;

    const bindChipLogoFallbacks = () => {
        document.querySelectorAll('.ai-chip-logo[data-letter]').forEach(img => {
            if (img.dataset.bound) return;   // 动态渲染会重复调用:避免重复绑定
            img.dataset.bound = '1';
            const fallback = () => {
                if (img.dataset.failed) return;
                img.dataset.failed = '1';
                const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
                svg.setAttribute('class', 'ai-chip-logo ai-chip-badge');
                svg.setAttribute('viewBox', '0 0 16 16');
                svg.innerHTML = `<rect width="16" height="16" rx="4" fill="${img.dataset.color || '#888'}"/><text x="8" y="11.5" text-anchor="middle" font-size="9" font-weight="700" fill="#fff" font-family="inherit">${img.dataset.letter || '?'}</text>`;
                img.replaceWith(svg);
            };
            img.addEventListener('error', fallback);
            if (img.complete && img.naturalWidth === 0) fallback();
        });
    };
    bindChipLogoFallbacks();

    // 首页五个防护灯 = 五个实时防护模块的开关(config 里对应的 *_switch,后端按实际线程状态写回)。
    // 总述文案必须跟着灯走:全开才是「已受到防护」,否则说「未完全开启 / 未开启」。
    // 原来文案写死在模板的 data-i18n 上,新装默认五个模块全关时会出现
    // 「一边写『此装置已受到防护』、一边五个灰点」的自相矛盾。
    // driver_alert_exempt(默认开,设置页可关)把驱动防护从总述判断里摘出去:
    // 灯仍如实显示驱动状态,只是内核驱动装不上的机器不该永远挂着「未完全开启」。
    const PROTECT_LIGHT_KEYS = ['process', 'document', 'system', 'network', 'driver'];
    const updateProtectionLights = (cfg) => {
        PROTECT_LIGHT_KEYS.forEach((key) => {
            const enabled = !!(cfg && cfg[key + '_switch']);
            document.getElementById('light_' + key)?.classList.toggle('on', enabled);
        });
        // driver_home_hidden(默认关)把驱动灯整个从首页拿掉。
        // 灯都不显示了就不能再拿它参与总述:否则会出现「其余四格全亮、文案却写
        // 未完全开启」——用户看不到是哪一格在拖后腿。所以隐藏时一并从计数集合里摘掉。
        const driverHidden = !!(cfg && cfg.driver_home_hidden);
        document.getElementById('light_driver')?.classList.toggle('hidden', driverHidden);
        const brand = document.querySelector('.status-brand');
        if (!brand) return;
        const judged = (cfg && cfg.driver_alert_exempt)
            ? PROTECT_LIGHT_KEYS.filter((key) => key !== 'driver')
            : PROTECT_LIGHT_KEYS;
        const counted = driverHidden ? judged.filter((key) => key !== 'driver') : judged;
        const judgedOn = counted.filter((key) => !!(cfg && cfg[key + '_switch'])).length;
        const full = judgedOn === counted.length;
        brand.classList.toggle('state-warn', !full);
        const title = brand.querySelector('.state-title');
        if (title) {
            // 全开时与模板初始文案一致;否则换文案,由本函数独占维护(translateText 之后会再调一次)
            title.textContent = getMsg(full ? 'status_protected' : (judgedOn ? 'status_partial' : 'status_off'));
        }
        // 带对勾的盾 + 「防护未完全开启」同样自相矛盾,未全开时换素盾
        brand.querySelector('.state-icon use')?.setAttribute('href', full ? '#i-shield-check' : '#i-shield');
    };

    // 待处理告警 chip 现在是筛选器(同其他日志筛选):点击展示当前弹窗队列;
    // 打开告警窗改由队列条目点击触发(见 home_log_list 点击处理)
    const pendingThreatButton = document.getElementById('pending_threats_btn');
    const refreshPendingThreats = async () => {
        if (window.pywebview?.api && !document.hidden) {
            try {
                const count = await window.pywebview.api.get_pending_threat_count();
                pendingThreatButton?.classList.toggle('hidden', count === 0);
                const label = document.getElementById('pending_threats_count');
                if (label && label.textContent !== String(count)) label.textContent = String(count);
                if (homeLogFilter === 'pending') {
                    if (count > 0) {
                        await fetchPendingThreatQueue();
                    } else {
                        // 队列已清空:回退到「全部」,不把用户停在空筛选上
                        pendingThreatEvents = [];
                        homeLogFilter = 'all';
                        document.querySelectorAll('.log-filter').forEach(b => b.classList.toggle('active', b.dataset.filter === 'all'));
                        renderHomeLogs();
                    }
                }
            } catch (error) { console.error('Pending threats refresh failed', error); }
        }
        window.setTimeout(refreshPendingThreats, 1500);
    };
    refreshPendingThreats();

    document.querySelectorAll('.log-filter').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.log-filter').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            homeLogFilter = btn.dataset.filter;
            renderHomeLogs();
            if (homeLogFilter === 'pending') fetchPendingThreatQueue();
        });
    });

    document.getElementById('home_log_export')?.addEventListener('click', () => {
        window.pywebview?.api.export_logs().then(res => {
            if (res) window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_export_success"), "info");
        });
    });

    document.getElementById('home_log_list')?.addEventListener('click', (e) => {
        // 待处理队列条目:点击打开告警窗进行处理
        if (e.target.closest('.home-log-item.lv-PENDING')) {
            window.pywebview?.api.show_pending_threats?.().catch(error => reportStartupError('pending-threats', error));
            return;
        }
        const li = e.target.closest('.home-log-item');
        if (!li || !li.classList.contains('lv-BLOCK')) return;

        const action = li.dataset.action || '';
        const pid = li.dataset.pid || '';
        const path = li.dataset.path || '';
        let target = null, search = '';

        if (action === 'File Block' || action === 'Deferred Scan Block') {
            target = 'quarantine_window';
            search = path;
        } else if (action === 'Process Block' || action === 'Process DLL Block') {
            target = 'taskmgr_window';
            search = pid;
        } else if (action === 'Network Block') {
            target = 'netmon_window';
            search = pid;
        }

        if (!target) return;
        switchPage(target);
        const searchInput = document.querySelector(`#${target} .search-box input`);
        if (searchInput && search) {
            searchInput.value = search;
            searchInput.dispatchEvent(new Event('input'));
        }
    });

    const contextMenu = document.createElement('div');
    contextMenu.className = 'custom-context-menu';
    contextMenu.innerHTML = `
        <div class="custom-context-menu-item" id="ctx_open_location"><svg aria-hidden="true" focusable="false"><use href="#i-folder"/></svg><span data-i18n="ctx_open_loc"></span></div>
        <div class="custom-context-menu-item" id="ctx_copy_cell"><svg aria-hidden="true" focusable="false"><use href="#i-copy"/></svg><span data-i18n="ctx_copy_cell"></span></div>`;
    const copyRowItem = contextMenu.querySelector('#ctx_copy_cell').cloneNode(true);
    copyRowItem.id = 'ctx_copy_row';
    copyRowItem.querySelector('span').setAttribute('data-i18n', 'ctx_copy_row');
    contextMenu.appendChild(copyRowItem);
    document.body.appendChild(contextMenu);
    let ctxTarget = null;
    let ctxCellText = null;
    let ctxRowText = null;

    const showContextMenu = (e) => {
        e.preventDefault();
        contextMenu.querySelector('#ctx_open_location').classList.toggle('hidden', !ctxTarget);
        contextMenu.querySelector('#ctx_copy_cell').classList.toggle('hidden', ctxCellText === null);
        contextMenu.querySelector('#ctx_copy_row').classList.toggle('hidden', ctxRowText === null);
        for (const key of ['ctx_open_loc', 'ctx_copy_cell', 'ctx_copy_row']) {
            contextMenu.querySelector(`[data-i18n="${key}"]`).textContent = getMsg(key);
        }
        contextMenu.style.left = `${e.clientX}px`;
        contextMenu.style.top = `${e.clientY}px`;
        contextMenu.classList.add('show');
        const rect = contextMenu.getBoundingClientRect();
        contextMenu.style.left = `${Math.max(0, Math.min(e.clientX, window.innerWidth - rect.width - 5))}px`;
        contextMenu.style.top = `${Math.max(0, Math.min(e.clientY, window.innerHeight - rect.height - 5))}px`;
    };

    const copyTextToClipboard = async (text) => {
        if (navigator.clipboard?.writeText) {
            try {
                await navigator.clipboard.writeText(text);
                return;
            } catch (e) {}
        }

        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        textarea.style.pointerEvents = 'none';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        document.execCommand('copy');
        textarea.remove();
    };

    document.addEventListener('contextmenu', (e) => {
        ctxTarget = null;
        ctxCellText = null;
        ctxRowText = null;
        const logRow = e.target.closest('#home_log_list .home-log-item');
        if (logRow) {
            ctxRowText = logRow.dataset.copyText;
            const cell = e.target.closest('span');
            ctxCellText = cell ? cell.textContent : null;
            showContextMenu(e);
            return;
        }
        const li = e.target.closest('.manage-list-item');
        const rowCol = e.target.closest('.row-col');
        if (li && rowCol) {
            const cb = li.querySelector('input[type="checkbox"]');
            if (cb && cb.dataset.path && cb.dataset.path !== "path_unknown") {
                ctxTarget = cb.dataset.path;
                ctxCellText = rowCol.textContent;
                showContextMenu(e);
                return;
            }
        }
        contextMenu.classList.remove('show');
    });
    document.addEventListener('click', (e) => { if (!e.target.closest('.custom-context-menu')) contextMenu.classList.remove('show'); });
    document.addEventListener('scroll', () => contextMenu.classList.remove('show'), true);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') contextMenu.classList.remove('show'); });
    document.getElementById('ctx_open_location').addEventListener('click', () => {
        if (window.pywebview && ctxTarget) window.pywebview.api.open_file_location(ctxTarget);
        contextMenu.classList.remove('show');
    });
    document.getElementById('ctx_copy_cell').addEventListener('click', async () => {
        const text = ctxCellText;
        contextMenu.classList.remove('show');
        if (text !== null) await copyTextToClipboard(text);
    });

    document.getElementById('ctx_copy_row').addEventListener('click', async () => {
        const text = ctxRowText;
        contextMenu.classList.remove('show');
        if (text !== null) await copyTextToClipboard(text);
    });

    initI18nKeys();

    const bindSettingAction = (key, action) => {
        const item = Array.from(document.querySelectorAll('#about_window .list-item, #setting_window .list-item')).find(el => {
            const h2 = el.querySelector('h2');
            return h2 && h2.getAttribute('data-i18n') === key;
        });
        
        if (item) {
            const btn = item.querySelector('button');
            const isAboutItem = item.closest('#about_window') !== null;

            if (isAboutItem) {
                item.style.cursor = 'pointer';
                item.dataset.action = key;
                item.addEventListener('click', action);
                return;
            }
            
            if (btn) {
                btn.addEventListener('click', action);
            } else {
                item.style.cursor = 'pointer';
                item.dataset.action = key;
                item.addEventListener('click', action);
            }
        }
    };

    bindSettingAction('key_product', async () => {
        if (!window.pywebview) return;
        try {
            const cfg = await window.pywebview.api.get_config();
            if (cfg?.api_key_configured ?? (typeof cfg?.api_key === "string" && cfg.api_key.trim() !== "")) {
                window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_key_activated"), "info");
            }
        } catch (e) {}
    });

    bindSettingAction('web_official', () => window.pywebview?.api.open_website());

    const updateModalState = { result: null, downloading: false, pageUrl: '', downloadId: null,
        revision: -1, view: 0, phase: 'idle', percent: 0, installerPath: null, installIntent: null };
    let updateCheck = 0;
    let updateChecking = false;
    let updateDisposed = false;
    const updateWaits = new Set();
    const updateText = key => {
        const text = {
            simplified_switch: { checking: '正在检查更新…', timeout: '请求响应超时，未自动重试。请确认当前状态。',
                unavailable: '暂时无法确认下载状态，请稍后重新打开。', verifying: '正在校验安装包…',
                installing: '安装程序正在运行，请勿重复发起。', unknown: '无法确认安装是否启动，未重复发起。请检查安装程序后重新启动应用。',
                exited: '安装程序已退出，请重新检查版本。', unknownTotal: '总大小未知', failed: '操作失败，请重试。' },
            traditional_switch: { checking: '正在檢查更新…', timeout: '請求回應逾時，未自動重試。請確認目前狀態。',
                unavailable: '暫時無法確認下載狀態，請稍後重新開啟。', verifying: '正在驗證安裝包…',
                installing: '安裝程式正在執行，請勿重複發起。', unknown: '無法確認安裝是否啟動，未重複發起。請檢查安裝程式後重新啟動應用。',
                exited: '安裝程式已退出，請重新檢查版本。', unknownTotal: '總大小未知', failed: '操作失敗，請重試。' },
            english_switch: { checking: 'Checking for updates…', timeout: 'The response timed out. No automatic retry was sent; check the current state.',
                unavailable: 'Download state is unavailable. Reopen this window to check again.', verifying: 'Verifying the installer…',
                installing: 'The installer is running. Do not start it again.', unknown: 'The launch result is unknown. No retry was sent; check the installer and restart the application.',
                exited: 'The installer has exited. Check the version again.', unknownTotal: 'Total size unknown', failed: 'The operation failed. Please try again.' },
        };
        return (text[appState.lang] || text.english_switch)[key];
    };
    const updateRpc = (operation, timeout = 5000) => new Promise((resolve, reject) => {
        let settled = false;
        let timer;
        const finish = (callback, value) => {
            if (settled) return;
            settled = true; clearTimeout(timer); updateWaits.delete(cancel); callback(value);
        };
        const cancel = () => finish(reject, Object.assign(new Error('Update view closed'), { cancelled: true }));
        timer = setTimeout(() => finish(reject, Object.assign(new Error(updateText('timeout')), { timedOut: true })), timeout);
        updateWaits.add(cancel);
        Promise.resolve().then(operation).then(value => finish(resolve, value), error => finish(reject, error));
    });
    const setModalElement = (id, show) => document.getElementById(id)?.classList.toggle('hidden', !show);
    const showUpdateStatus = text => {
        const element = document.getElementById('update_modal_status');
        if (element) { element.textContent = String(text || ''); element.classList.remove('hidden'); }
    };
    const showUpdateError = async text => {
        showUpdateStatus(text);
        try {
            await updateRpc(() => window.pywebview.api.show_alert(getMsg('title_error'), String(text), 'error'));
        } catch (error) {
            if (!error.cancelled) { try { window.alert(String(text)); } catch (_) {} }
        }
    };
    const currentUpdateAsset = () => updateModalState.result?.asset;
    const matchesUpdateAsset = state => {
        const asset = currentUpdateAsset();
        return !!asset && typeof asset.asset_id === 'string' && asset.asset_id.length === 64
            && state?.asset_id === asset.asset_id && state.asset_url === asset.url
            && state.file_name === asset.name;
    };
    const syncUpdateSweep = () => {
        const track = document.getElementById('update_progress_track');
        const visible = !updateDisposed && !document.hidden && !document.getElementById('update_modal')?.classList.contains('hidden');
        const running = visible && updateModalState.phase === 'downloading' && updateModalState.percent < 100;
        track?.classList.toggle('is-downloading', !!running);
    };
    const setUpdateProgress = state => {
        const track = document.getElementById('update_progress_track');
        const fill = document.getElementById('update_progress_fill');
        const text = document.getElementById('update_progress_text');
        const known = typeof state.percent === 'number' && Number.isFinite(state.percent) && state.percent >= 0;
        const percent = known ? Math.min(100, Math.max(0, state.percent)) : -1;
        const received = typeof state.received === 'number' && Number.isFinite(state.received) ? Math.max(0, state.received) : 0;
        updateModalState.percent = percent;
        if (fill) fill.style.width = String(known ? percent : 0) + '%';
        if (track) {
            track.style.setProperty('--update-progress', String(known ? percent : 0) + '%');
            track.classList.toggle('is-complete', known && percent >= 100);
            track.classList.toggle('is-indeterminate', !known);
            if (known) track.setAttribute('aria-valuenow', String(percent)); else track.removeAttribute('aria-valuenow');
            track.setAttribute('aria-label', getMsg('btn_download'));
            track.setAttribute('aria-valuetext', known ? String(percent) + '%' : formatSize(received) + ' · ' + updateText('unknownTotal'));
        }
        if (text) text.textContent = known ? String(percent) + '%' : formatSize(received);
        syncUpdateSweep();
    };
    const applyDownloadState = (state, restore = false) => {
        if (!matchesUpdateAsset(state) || !/^[0-9a-f]{32}$/.test(String(state.download_id || ''))
                || !Number.isInteger(state.revision) || state.revision < 0) return false;
        if (restore && !updateModalState.downloadId) updateModalState.downloadId = state.download_id;
        if (state.download_id !== updateModalState.downloadId || state.revision < updateModalState.revision) return false;
        const phases = ['downloading', 'verifying', 'ready', 'failed', 'installing', 'install_unknown', 'installer_finished'];
        if (!phases.includes(state.phase)) return false;
        const result = state.result || {};
        if (state.phase === 'ready' && (result.success !== true || typeof result.path !== 'string')) return false;
        updateModalState.revision = state.revision;
        updateModalState.phase = state.phase;
        updateModalState.downloading = state.phase === 'downloading' || state.phase === 'verifying';
        const installing = state.phase === 'installing' || state.phase === 'install_unknown';
        const intent = updateModalState.installIntent;
        if (intent && (state.phase === 'installer_finished' || state.phase === 'failed'
                || (state.phase === 'ready' && state.revision > intent.revision && state.error))) updateModalState.installIntent = null;
        const unresolved = installing || !!updateModalState.installIntent;
        updateModalState.installerPath = state.phase === 'ready' && !unresolved ? result.path : null;
        setUpdateProgress(state);
        setModalElement('update_modal_progress', state.phase !== 'failed');
        const ready = state.phase === 'ready';
        setModalElement('update_install_btn', ready || installing || !!updateModalState.installIntent);
        const install = document.getElementById('update_install_btn');
        if (install) install.disabled = !ready || unresolved;
        setModalElement('update_download_btn', !ready && !installing && !updateModalState.installIntent);
        const download = document.getElementById('update_download_btn');
        if (download) download.disabled = updateModalState.downloading || unresolved || updateChecking;
        if (state.phase === 'downloading') setModalElement('update_modal_status', false);
        else if (state.phase === 'verifying') showUpdateStatus(updateText('verifying'));
        else if (unresolved) showUpdateStatus(updateText(state.phase === 'install_unknown' ? 'unknown' : 'installing'));
        else if (ready) showUpdateStatus(state.error || getMsg('msg_update_downloaded') + ' ' + result.path);
        else if (state.phase === 'failed') showUpdateStatus(getMsg('msg_update_download_fail') + '\n' + String(result.error || state.error || ''));
        else showUpdateStatus(updateText('exited'));
        return true;
    };
    const updateErrorMessage = res => {
        const messages = {
            repository_unavailable: '更新仓库不可访问（HTTP 404），请确认仓库已公开且地址正确。',
            rate_limited: 'GitHub 暂时限制了请求，请稍后重试。',
            network_error: '连接更新服务器失败，请检查网络和系统代理。',
            invalid_response: '更新服务器返回的数据格式异常。',
        };
        const english = {
            repository_unavailable: 'Update repository unavailable (HTTP 404). Check its visibility and address.',
            rate_limited: 'GitHub temporarily limited requests. Please try again later.',
            network_error: 'Could not connect to the update server. Check your network and system proxy.',
            invalid_response: 'The update server returned an unexpected response.',
        };
        const reason = (/^zh/.test(document.documentElement.lang) ? messages : english)[res?.error_code];
        return `${getMsg('msg_update_fail')}${reason ? `\n${reason}` : ''}${res?.detail ? `\n${res.detail}` : ''}`;
    };


    const openUpdateModal = async (res) => {
        const view = ++updateModalState.view;
        updateModalState.result = res;
        Object.assign(updateModalState, { downloadId: null, revision: -1, installerPath: null,
            phase: 'idle', percent: 0, installIntent: null });
        updateModalState.downloading = false;
        // 本仓库发布页/下载按钮只在自身有更新时出现;上游单独提示时只给上游发布页,
        // 免得两个「发布页」按钮指向不同项目,也免得给出无从下载的按钮
        const selfUpdate = !!res.has_update;
        // 上游跟进提示(开发者模式专有):没带 upstream 字段就是普通模式,整块不出现
        const upstream = res.upstream && res.upstream.has_update ? res.upstream : null;
        updateModalState.pageUrl = selfUpdate ? (res.url || '') : '';
        const upstreamBox = document.getElementById('update_modal_upstream');
        if (upstreamBox) {
            if (upstream) {
                upstreamBox.textContent = `${getMsg('msg_upstream_new').replace('{0}', upstream.latest).replace('{1}', upstream.tracked)}\n${getMsg('msg_upstream_follow')}`;
                upstreamBox.classList.remove('hidden');
            } else {
                upstreamBox.textContent = '';
                upstreamBox.classList.add('hidden');
            }
        }
        const upstreamBtn = document.getElementById('update_upstream_btn');
        if (upstreamBtn) {
            upstreamBtn.classList.toggle('hidden', !upstream);
            upstreamBtn.dataset.url = upstream ? upstream.url : '';
        }
        const title = document.getElementById('update_modal_title');
        if (title) {
            const titleKey = res.has_update ? 'msg_new_version' : 'msg_new_version_upstream';
            title.textContent = getMsg(titleKey);
            title.dataset.i18n = titleKey;
        }
        setModalElement('update_page_btn', !!updateModalState.pageUrl);
        const version = document.getElementById('update_modal_version');
        if (version) {
            if (res.has_update) {
                version.textContent = `${res.current} -> ${res.latest}`;
                version.classList.remove('hidden');
            } else {
                version.textContent = '';
                version.classList.add('hidden');
            }
        }
        const asset = document.getElementById('update_modal_asset');
        if (asset) {
            if (selfUpdate && res.asset && res.asset.name) {
                const sizeText = res.asset.size > 0 ? ` (${formatSize(res.asset.size)})` : '';
                asset.textContent = `${res.asset.name}${sizeText}`;
                asset.classList.remove('hidden');
            } else {
                asset.textContent = '';
                asset.classList.add('hidden');
            }
        }
        setModalElement('update_modal_progress', false);
        setModalElement('update_modal_status', false);
        // 能下载的只有本仓库安装包:上游提示没有对应安装包,不给下载按钮
        setModalElement('update_download_btn', selfUpdate && !!(res.asset && res.asset.url));
        setModalElement('update_install_btn', false);
        const downloadBtn = document.getElementById('update_download_btn');
        if (downloadBtn) downloadBtn.disabled = false;
        const fill = document.getElementById('update_progress_fill');
        if (fill) fill.style.width = '0%';
        setUpdateProgress({ percent: 0, received: 0 });
        const progressText = document.getElementById('update_progress_text');
        if (progressText) progressText.textContent = '0%';

        const changelog = document.getElementById('update_modal_changelog');
        if (changelog) {
            // 自身有新版展示自身日志;自身已是最新、上游有新版时改展示上游日志
            const notes = selfUpdate
                ? { body: res.body, latest: res.latest, at: res.published_at }
                : (upstream ? { body: upstream.body, latest: upstream.latest, at: upstream.published_at } : null);
            const body = String((notes && notes.body) || '').trim();
            if (body) {
                const meta = notes.at
                    ? `<span class="changelog-meta">${escapeHtml(String(notes.latest))} · ${escapeHtml(String(notes.at))}</span>`
                    : `<span class="changelog-meta">${escapeHtml(String(notes.latest))}</span>`;
                changelog.innerHTML = meta + escapeHtml(body);
                changelog.classList.remove('hidden');
            } else {
                changelog.innerHTML = '';
                changelog.classList.add('hidden');
            }
        }

        document.getElementById('update_modal')?.classList.remove('hidden');

        // 之前已开始的下载:直接恢复进度,不再提示重复下载
        if (!selfUpdate || !res.asset?.asset_id) return;
        try {
            const state = await updateRpc(() => window.pywebview.api.get_update_download_state());
            if (view === updateModalState.view) applyDownloadState(state, true);
        } catch (error) {
            if (view === updateModalState.view) showUpdateStatus(updateText('unavailable'));
        }
    };

    const closeUpdateModal = () => {
        updateModalState.view += 1;
        document.getElementById('update_modal')?.classList.add('hidden');
        syncUpdateSweep();
    };
    window.updateDownloadState = state => applyDownloadState(state);
    window.updateDownloadProgress = payload => applyDownloadState({ ...payload, phase: payload?.phase || 'downloading' });
    window.updateDownloadFinished = result => applyDownloadState({ ...result,
        phase: result?.phase || (result?.success ? 'ready' : 'failed'), result });
    const restoreUpdateState = async view => {
        const state = await updateRpc(() => window.pywebview.api.get_update_download_state());
        if (view !== updateModalState.view) return false;
        return applyDownloadState(state, !updateModalState.downloadId);
    };
    const downloadIdentity = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, '0')).join('');
    document.getElementById('update_download_btn')?.addEventListener('click', async () => {
        const asset = currentUpdateAsset();
        if (!asset?.asset_id || !window.pywebview || updateModalState.downloading || updateChecking) return;
        const view = updateModalState.view;
        const id = downloadIdentity();
        Object.assign(updateModalState, { downloadId: id, revision: -1, installerPath: null, installIntent: null });
        applyDownloadState({ download_id: id, asset_id: asset.asset_id, asset_url: asset.url, file_name: asset.name,
            revision: 0, phase: 'downloading', received: 0, total: asset.size || 0, percent: asset.size ? 0 : -1 });
        try {
            const response = await updateRpc(() => window.pywebview.api.download_update(asset.url, asset.name, id));
            if (view !== updateModalState.view || id !== updateModalState.downloadId
                    || currentUpdateAsset()?.asset_id !== asset.asset_id) return;
            if (response?.already && matchesUpdateAsset(response.state)) {
                updateModalState.downloadId = response.state.download_id;
                updateModalState.revision = -1;
            }
            if (response?.state) applyDownloadState(response.state);
            if (!response?.success) {
                updateModalState.downloading = false;
                updateModalState.phase = 'failed'; syncUpdateSweep();
                const button = document.getElementById('update_download_btn'); if (button) button.disabled = false;
                await showUpdateError(response?.error || updateText('failed'));
            }
        } catch (error) {
            if (view !== updateModalState.view || id !== updateModalState.downloadId || error.cancelled) return;
            try { if (await restoreUpdateState(view)) return; } catch (_) {}
            updateModalState.phase = 'unknown'; updateModalState.downloading = false; syncUpdateSweep();
            showUpdateStatus(error.timedOut ? updateText('timeout') : updateText('unavailable'));
            const button = document.getElementById('update_download_btn'); if (button) button.disabled = false;
        }
    });
    document.getElementById('update_install_btn')?.addEventListener('click', async () => {
        if (updateModalState.phase !== 'ready' || !updateModalState.installerPath || updateModalState.installIntent || !window.pywebview) return;
        const view = updateModalState.view;
        const id = updateModalState.downloadId;
        const path = updateModalState.installerPath;
        updateModalState.installIntent = { id, revision: updateModalState.revision };
        document.getElementById('update_install_btn').disabled = true;
        showUpdateStatus(updateText('installing'));
        try {
            const accepted = await updateRpc(() => window.pywebview.api.run_update_installer(path, id));
            if (view !== updateModalState.view || id !== updateModalState.downloadId) return;
            if (accepted === true) closeUpdateModal();
            else {
                await restoreUpdateState(view);
                if (updateModalState.phase !== 'install_unknown') await showUpdateError(getMsg('msg_update_install_fail'));
            }
        } catch (error) {
            if (view !== updateModalState.view || id !== updateModalState.downloadId || error.cancelled) return;
            try { await restoreUpdateState(view); } catch (_) {}
            showUpdateStatus(updateText('unknown'));
        }
    });
    document.getElementById('update_upstream_btn')?.addEventListener('click', event => {
        const url = event.currentTarget?.dataset?.url;
        if (url) Promise.resolve(window.pywebview?.api.open_url(url)).catch(error => showUpdateError(String(error)));
    });
    document.getElementById('update_page_btn')?.addEventListener('click', () => {
        const url = updateModalState.pageUrl || updateModalState.result?.url;
        if (url) Promise.resolve(window.pywebview?.api.open_url(url)).catch(error => showUpdateError(String(error)));
    });
    document.getElementById('update_close_btn')?.addEventListener('click', closeUpdateModal);
    const checkForUpdates = async () => {
        if (updateChecking || !window.pywebview) return;
        updateChecking = true;
        const token = ++updateCheck;
        const view = updateModalState.view;
        const quick = document.getElementById('quick_update_btn');
        if (quick) { quick.disabled = true; quick.setAttribute('aria-busy', 'true'); }
        try {
            const response = await updateRpc(() => window.pywebview.api.check_update(), 45000);
            if (token !== updateCheck || view !== updateModalState.view) return;
            if (!response || response.error) await showUpdateError(updateErrorMessage(response || { error_code: 'invalid_response' }));
            else if (response.has_update || response.upstream?.has_update) await openUpdateModal(response);
            else await updateRpc(() => window.pywebview.api.show_alert(getMsg('title_prompt'), getMsg('msg_latest_version') + ' ' + response.current, 'info'));
        } catch (error) {
            if (token === updateCheck && view === updateModalState.view && !error.cancelled) await showUpdateError(error.timedOut ? updateText('timeout') : String(error.message || error));
        } finally {
            if (token === updateCheck) {
                updateChecking = false;
                if (quick) { quick.disabled = false; quick.removeAttribute('aria-busy'); }
                const download = document.getElementById('update_download_btn');
                if (download && !updateModalState.downloading && !updateModalState.installIntent) download.disabled = false;
            }
        }
    };
    bindSettingAction('update_check', checkForUpdates);
    document.addEventListener('visibilitychange', syncUpdateSweep);
    window.addEventListener('pagehide', () => {
        updateDisposed = true; updateCheck += 1; updateModalState.view += 1; updateChecking = false;
        for (const cancel of [...updateWaits]) cancel();
        syncUpdateSweep();
    });
    window.addEventListener('pageshow', () => {
        updateDisposed = false;
        const quick = document.getElementById('quick_update_btn');
        if (quick) { quick.disabled = false; quick.removeAttribute('aria-busy'); }
        syncUpdateSweep();
    });

    const checkSystemNotifyPermission = () => {
        window.pywebview.api.check_notification_permission().then(res => {
            if (!res || !res.supported) {
                window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_notify_unsupported"), "info");
            } else if (!res.enabled) {
                /* 权限正常保持静默,仅异常才提示并引导 */
                window.pywebview.api.show_confirm(getMsg("title_prompt"), getMsg("msg_notify_disabled")).then(ok => {
                    if (ok) window.pywebview.api.open_notification_settings();
                });
            }
        });
    };

    document.getElementById('notify_channel_select')?.addEventListener('change', (e) => {
        if (!window.pywebview) return;
        const channel = e.target.value;
        window.pywebview.api.update_config('notify_channel', channel).then(saved => {
            // 选择系统渠道时立即检查通知权限
            if ((saved ?? channel) === 'system') checkSystemNotifyPermission();
        });
    });

    const changelogState = { loaded: false, data: null, tab: 'cyanmod' };

    const versionDigits = (s) => (String(s).match(/\d+/g) || []).map(Number);

    const versionAtMost = (a, b) => {
        const da = versionDigits(a), db = versionDigits(b);
        const len = Math.max(da.length, db.length);
        for (let i = 0; i < len; i++) {
            const x = da[i] || 0, y = db[i] || 0;
            if (x !== y) return x < y;
        }
        return true;
    };

    const fetchReleases = async (repo, maxVersion) => {
        // 变更记录不再前端裸 fetch GitHub API(无任何容错,GitHub 抖动时本页必挂):
        // 走 Python 桥 fetch_release_changelog,与「检查更新」共用代理+镜像阶梯
        const api = window.pywebview?.api;
        if (!api?.fetch_release_changelog) throw new Error('bridge unavailable');
        const res = await api.fetch_release_changelog(repo, 20);
        if (!res || !res.success) throw new Error((res && res.error_code) || 'changelog unavailable');
        return (res.releases || []).filter(e => !maxVersion || (versionDigits(e.tag).length && versionAtMost(e.tag, maxVersion)));
    };

    const renderChangelog = () => {
        const body = document.getElementById('changelog_body');
        const note = document.getElementById('changelog_note');
        if (!body) return;

        if (note) {
            if (changelogState.tab === 'upstream' && changelogState.data && !changelogState.data.error && changelogState.data.tracked) {
                note.textContent = getMsg('changelog_tracked').replace('{0}', 'v' + changelogState.data.tracked);
                note.classList.remove('hidden');
            } else {
                note.classList.add('hidden');
            }
        }

        if (!changelogState.data) {
            body.innerHTML = `<div class="changelog-placeholder">${escapeHtml(getMsg('changelog_loading'))}</div>`;
            return;
        }

        if (changelogState.data.error) {
            body.innerHTML = `<div class="changelog-placeholder">${escapeHtml(getMsg('changelog_failed'))}</div>`;
            return;
        }

        const entries = changelogState.data[changelogState.tab] || [];

        if (!entries.length) {
            body.innerHTML = `<div class="changelog-placeholder">${escapeHtml(getMsg('changelog_empty'))}</div>`;
            return;
        }

        body.innerHTML = entries.map(e => `
            <div class="changelog-entry">
                <div class="changelog-entry-head">
                    <span class="changelog-tag">${escapeHtml(e.tag)}</span>
                    <span class="changelog-name">${escapeHtml(e.name || '')}</span>
                    <span class="changelog-date">${escapeHtml(e.date || '')}</span>
                </div>
                ${e.body ? `<div class="changelog-text">${escapeHtml(e.body)}</div>` : ''}
            </div>`).join('');
    };

    const loadChangelogs = () => {
        if (changelogState.loaded) {
            renderChangelog();
            return;
        }

        renderChangelog();
        const tracked = appState.upstreamTracked || '3.7.1';

        Promise.all([
            fetchReleases('upcyan/PYAS_cyanmod', null).catch(() => null),
            fetchReleases('87owo/PYAS', tracked).catch(() => null)
        ]).then(([cyanmod, upstream]) => {
            const failed = cyanmod === null && upstream === null;
            changelogState.data = { cyanmod: cyanmod || [], upstream: upstream || [], tracked, error: failed };
            changelogState.loaded = true;
            renderChangelog();
        });
    };

    document.querySelectorAll('.changelog-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.changelog-tab').forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            changelogState.tab = tab.dataset.tab;
            renderChangelog();
            if (!changelogState.loaded) loadChangelogs();
        });
    });
    
    bindSettingAction('opt_reset', async () => {
        const api = window.pywebview?.api;
        if (!api) return;
        let saved = false;
        try {
            if (!await api.show_confirm(getMsg("title_prompt"), getMsg("opt_reset_desc"))) return;
            saved = await api.reset_config() === true;
        } catch (error) {
            console.error("PYAS reset:", error);
        }
        await api.show_alert(
            getMsg(saved ? "title_prompt" : "title_error"),
            getMsg(saved ? "msg_reset_success" : "msg_reset_failed"),
            saved ? "info" : "error"
        );
    });
    document.getElementById('clear_alert_rules')?.addEventListener('click', async () => {
        const api = window.pywebview?.api;
        if (!api) return;
        const chinese = /^zh/.test(document.documentElement.lang);
        if (!await api.show_confirm(getMsg('title_prompt'), chinese ? '清除全部已记住的告警决定？以后重新询问。' : 'Clear all remembered alert decisions? Future alerts will prompt again.')) return;
        const success = await api.clear_alert_decisions();
        await api.show_alert(getMsg('title_prompt'), success ? (chinese ? '已清除。' : 'Cleared.') : (chinese ? '保存失败，未清除。' : 'Could not save. Rules were preserved.'), success ? 'info' : 'error');
    });


    // 一个动作条,两种状态:未选行时给"与选择无关"的动作,选行后换成"对选中行生效"的动作。
    // 动作仍通过隐藏的 select 派发 change,复用原有处理链路;文案取 data-i18n,跟着语言走。
    // 这些动作都依赖“选中了哪些行”,统一进动作条;
    // 新增/全部清除这类与选择无关的动作留在工具栏按钮里
    const ACTION_VALUES = ['extract', 'remove', 'quarantine', 'whitelist',
        'view', 'end', 'delete', 'repair', 'enable', 'disable', 'export'];

    const buildActionBar = (select) => {
        const group = select.closest('.action-group') || select.parentNode;
        const page = select.closest('.page');
        const list = page ? page.querySelector('.manage-list') : null;
        const search = page ? page.querySelector('.sub-header-toolbar .search-box') : null;

        if (!group) return;

        select.style.display = 'none';

        // 选中态用一句摘要顶替搜索框的位置:不再把裸数字塞在搜索框和按钮之间
        const summary = document.createElement('div');
        summary.className = 'selection-summary';
        summary.hidden = true;

        const summaryText = document.createElement('span');
        summaryText.className = 'selection-text';
        summary.appendChild(summaryText);

        const clearBtn = document.createElement('button');
        clearBtn.type = 'button';
        clearBtn.className = 'link-btn';
        summary.appendChild(clearBtn);

        // 贴在标题右边(而不是挤在 spacer 之后),一眼看出"在选什么页、选了几项"
        const toolbar = page ? page.querySelector('.sub-header-toolbar') : null;
        const title = toolbar ? toolbar.querySelector('h2') : null;

        if (title && title.nextSibling) {
            toolbar.insertBefore(summary, title.nextSibling);
        } else {
            group.parentNode.insertBefore(summary, group);
        }

        const box = document.createElement('span');
        box.className = 'action-buttons';
        group.appendChild(box);

        const options = [...select.options].filter((o) => o.value && o.value !== 'none');
        const pageActions = options.filter((o) => !ACTION_VALUES.includes(o.value));
        const rowActions = options.filter((o) => ACTION_VALUES.includes(o.value));

        let mode = null;

        // disabled=true 时按钮照常显示但不可点 —— 让用户知道"这里有操作,先选行"
        const paint = (actions, disabled = false) => {
            box.textContent = '';

            actions.forEach((option) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'action-btn modern-btn';
                btn.disabled = disabled;
                const key = option.getAttribute('data-i18n');
                btn.textContent = key ? getMsg(key) : option.textContent;
                if (key) btn.setAttribute('data-i18n', key);

                btn.addEventListener('click', () => {
                    select.value = option.value;
                    select.dispatchEvent(new Event('change', { bubbles: true }));
                });

                box.appendChild(btn);
            });
        };

        const sync = () => {
            const checked = list ? list.querySelectorAll('.manage-list-item input[type="checkbox"]:checked').length : 0;
            const want = checked > 0 && rowActions.length ? 'rows' : 'page';

            if (want === mode) {
                if (want === 'rows') summaryText.textContent = formatMsg('selection_summary', String(checked));
                return;
            }

            mode = want;

            if (want === 'rows') {
                summaryText.textContent = formatMsg('selection_summary', String(checked));
                clearBtn.textContent = getMsg('selection_clear');
                clearBtn.hidden = false;
                summary.hidden = false;
                if (search) search.classList.add('is-hidden');
                paint(rowActions);
            } else {
                summary.hidden = true;
                if (search) search.classList.remove('is-hidden');

                // 页面本身没有"新增"类动作时(如启动项管理),把行动作常驻并置灰,
                // 否则用户看到的是一块空白,以为这页没有操作
                paint(pageActions.length ? pageActions : rowActions, !pageActions.length);
            }
        };

        clearBtn.addEventListener('click', () => {
            list?.querySelectorAll('.manage-list-item input[type="checkbox"]').forEach((cb) => { cb.checked = false; });

            // 只改 DOM 不够:网格的自选集合与表头全选框是它自己的状态,
            // 不同步的话表头会一直停在"已全选"的对勾上
            const widget = page ? page.querySelector('.manage-widget') : null;

            if (widget && widget.gridState) {
                widget.gridState.checkedSet.clear();
                widget.updateSelectAllState?.();
            }

            if (page && page.id === 'scan_window' && appState.virusMap) appState.virusMap.clear();

            list?.dispatchEvent(new Event('change', { bubbles: true }));
            sync();
        });

        if (list) {
            list.addEventListener('change', sync);
            // 行点击只改 checked、不派发 change,所以还要听 click(冒泡到列表),延后一拍等网格写完
            list.addEventListener('click', () => setTimeout(sync, 0));
            new MutationObserver(sync).observe(list, { childList: true, subtree: true });

            // 表头"全选"是网格构建 header 时才生成的,这里按元素绑定会扑空
            // (buildActionBar 先于 renderDataGrid 执行) → 全选后动作条永远收不到通知。
            // 改成 change 冒泡委托:header 何时重建都能接住。
            const grid = list.closest('.manage-widget');

            grid?.addEventListener('change', (event) => {
                if (event.target?.classList?.contains('select-all-cb')) setTimeout(sync, 0);
            });
        }

        sync();
    };

    const ACTION_SELECTS = [
        'whitelist_select', 'quarantine_select', 'release_select',
        'popup_select', 'custom_protect_select',
        'taskmgr_select', 'startup_select', 'junk_select',
        'repair_select', 'netmon_select', 'log_export_select',
    ];

    // 列表页统一空态:没有数据时不要只留一条光表头。
    // 用一行占位文本(在滚动容器内部,不额外做浮层),有数据就摘掉。
    const initGridEmptyStates = () => {
        document.querySelectorAll('.page .manage-widget').forEach((widget) => {
            const list = widget.querySelector('.manage-list');

            if (!list) return;

            const sync = () => {
                const rows = list.querySelectorAll('.manage-list-item').length;
                widget.classList.toggle('is-empty', rows === 0);

                const existing = list.querySelector('.manage-list-empty');

                if (rows === 0 && !existing) {
                    const li = document.createElement('li');
                    li.className = 'manage-list-empty';
                    li.textContent = getMsg('list_empty');
                    list.appendChild(li);
                } else if (rows > 0 && existing) {
                    existing.remove();
                }
            };

            new MutationObserver(sync).observe(list, { childList: true });
            sync();
        });
    };
    document.querySelectorAll('select.modern-select').forEach((select) => {
        // 动作型下拉一律铺成按钮条;真正的"取值型"下拉(语言/主题/扫描方式)才用自定义下拉
        if (ACTION_SELECTS.includes(select.id)) {
            buildActionBar(select);
            return;
        }

        buildCustomSelectElement(select);
    });
    renderDataGrid('#home_window', [], cols.log, 'id', false);
    renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', true);
    syncScanEmpty();   // 首屏就该是空态,而不是一条没有数据的表头
    initGridEmptyStates();   // 其余列表页同样要有空态

    renderDataGrid('#taskmgr_window', [], cols.process, 'pid', false);
    renderDataGrid('#startup_window', [], cols.startup, 'id', false);
    renderDataGrid('#junk_window', [], cols.junk, 'path', true);
    renderDataGrid('#repair_window', [], cols.repair, 'id', true);
    renderDataGrid('#shredder_window', [], cols.shredder, 'id', false);
    renderDataGrid('#whitelist_window', [], cols.fileList, 'path', false);
    renderDataGrid('#quarantine_window', [], cols.fileList, 'path', false);
    renderDataGrid('#custom_protect_window', [], cols.fileList, 'path', false);
    renderDataGrid('#popup_window', [], cols.popup, 'value', false);
    renderDataGrid('#log_export_window', [], cols.log, 'id', true);
    renderDataGrid('#release_window', [], cols.release, 'value', false);
    renderDataGrid('#netmon_window', [], cols.netmon, 'pid', false);

    let gridResizeTimer = null;
    const rescaleAllGrids = () => {
        document.querySelectorAll('.manage-widget, .virus-widget').forEach(widget => {
            if (!widget.getClientRects().length) return;
            const state = widget.gridState;
            if (!state || !Array.isArray(state.colWidths) || !state.colWidths.length) return;
            const containerWidth = widget.clientWidth || 800;
            const availableWidth = Math.max(containerWidth - 60 - (state.colWidths.length * 16), 400);
            const total = state.colWidths.reduce((sum, w) => sum + w, 0);
            if (total <= 0) return;
            state.colWidths = state.colWidths.map(w => Math.max((w / total) * availableWidth, 40));
            state.colWidths.forEach((w, idx) => widget.style.setProperty(`--col-${idx}`, `${w}px`));
        });
    };
    window.addEventListener('resize', () => {
        clearTimeout(gridResizeTimer);
        gridResizeTimer = setTimeout(rescaleAllGrids, 120);
    });

    const updateQuickScale = () => {
        const row = document.querySelector('.quick-actions-row');
        if (!row) return;
        const scale = Math.max(0.68, Math.min(1, row.clientWidth / 640));
        row.style.setProperty('--quick-scale', scale.toFixed(3));
        row.classList.toggle('quick-compact', row.clientWidth < 470);
    };
    updateQuickScale();
    let quickScaleFrame = null;
    window.addEventListener('resize', () => {
        if (quickScaleFrame !== null) return;
        quickScaleFrame = requestAnimationFrame(() => {
            quickScaleFrame = null;
            updateQuickScale();
        });
    });

    let pywebviewInitStarted = false;
    let pywebviewInitReady = false;
    let pywebviewInitAttempts = 0;
    let pywebviewInitTimer = null;
    const pywebviewInitDeadline = Date.now() + 30000;

    const reportStartupError = (stage, message) => {
        const text = String(message);
        console.error(`PYAS startup ${stage}:`, text);
        if (window.pywebview?.api?.report_ui_error) {
            window.pywebview.api.report_ui_error(stage, text).catch(() => {});
        }
    };

    const schedulePywebviewInit = (delay) => {
        clearTimeout(pywebviewInitTimer);
        pywebviewInitTimer = setTimeout(initializePywebview, delay);
    };

    const initializePywebview = async () => {
        if (pywebviewInitStarted || pywebviewInitReady || pywebviewInitAttempts >= 3) return;
        if (!window.pywebview?.api) {
            if (Date.now() < pywebviewInitDeadline) schedulePywebviewInit(250);
            else showStartupError("The Python interface bridge is unavailable. PYAS will attempt recovery.");
            return;
        }
        pywebviewInitStarted = true;
        pywebviewInitAttempts += 1;
        clearTimeout(pywebviewInitTimer);
        let timeoutId;
        let timedOut = false;
        let stage = 'get_config';
        const timeout = new Promise((_, reject) => {
            timeoutId = setTimeout(() => {
                timedOut = true;
                reject(new Error("Python interface initialization timed out"));
            }, 8000);
        });
        try {
            for (const error of (window.pyasStartupErrors || []).splice(0)) {
                reportStartupError(error.stage, error.message);
            }
            await Promise.race([(async () => {
                const cfg = await window.pywebview.api.get_config();
                if (timedOut) return;
                if (!cfg || typeof cfg !== 'object') throw new Error("Invalid configuration response");
                stage = 'ui_apply';
                const theme = cfg.theme || "white_switch";
                const lang = cfg.language || "english_switch";
                appState.firstLaunch = cfg.first_launch;
                applyTheme(theme);
                translateText(lang);
                updateCustomSelectUI('theme_select', theme);
                updateCustomSelectUI('lang_select', lang);
                const versionChip = document.getElementById('about_version');
                if (versionChip) versionChip.textContent = 'v' + (cfg.version || '');
                const titleVersion = document.getElementById('title_version');
                if (titleVersion) titleVersion.textContent = 'v' + (cfg.version || '');
                // 开发者模式(本地构建)在版本号后挂标识,与发布包区分
                document.getElementById('title_dev_badge')?.classList.toggle('hidden', !cfg.dev_channel);
                const notifySelect = document.getElementById('notify_channel_select');
                if (notifySelect) {
                    const channel = cfg.notify_channel === 'custom' ? 'custom' : 'system';
                    notifySelect.value = channel;
                    updateCustomSelectUI('notify_channel_select', channel);
                }
                appState.upstreamTracked = cfg.upstream_tracked || '3.7.0';
                appState.configCache = cfg;
                await window.refreshContextMenuStatus();
                updateProtectionLights(cfg);
                const timeoutInput = document.getElementById('interactive_timeout_input');
                if (timeoutInput) {
                    const parsed = parseInt(cfg.interactive_timeout, 10);
                    timeoutInput.value = Number.isFinite(parsed) ? Math.min(Math.max(parsed, 5), 300) : 30;
                }
                const aiModeSelect = document.getElementById('ai_mode_select');
                if (aiModeSelect) {
                    const aiMode = cfg.ai_provider_mode === 'cloud' ? 'cloud' : 'local';
                    aiModeSelect.value = aiMode;
                    updateCustomSelectUI('ai_mode_select', aiMode);
                    const baseUrl = document.getElementById('ai_base_url_input');
                    const apiKey = document.getElementById('ai_api_key_input');
                    const aiModel = document.getElementById('ai_model_input');
                    if (baseUrl) baseUrl.value = cfg.ai_base_url || '';
                    if (apiKey) apiKey.value = cfg.ai_api_key || '';
                    if (aiModel) aiModel.value = cfg.ai_model || '';
                    applyAiModeUI(aiMode);
                    refreshAiTokenUsage();
                }

                document.querySelectorAll('.toggle-switch input').forEach((toggle, index) => {
                    if (appState.firstLaunch) {
                        // 首启时防护开关一律置灰等引擎就绪;有配置键的项(含「驱动防护
                        // 不纳入警报」这类纯界面偏好)按配置值回填,置灰成关会让界面与新装默认值对不上
                        const configKey = toggle.dataset?.configKey;
                        toggle.checked = configKey ? !!cfg[configKey] : false;
                        toggle.disabled = true;
                    } else if (toggle.dataset.configKey) {
                        toggle.checked = !!cfg[toggle.dataset.configKey];
                    }
                });
                const fillTimeout = (id, key, fallback, min, max) => {
                    const input = document.getElementById(id);
                    if (!input) return;
                    let value = parseInt(cfg[key], 10);
                    if (!Number.isFinite(value)) value = fallback;
                    input.value = Math.min(Math.max(value, min), max);
                };
                fillTimeout('interactive_timeout_input', 'interactive_timeout', 30, 5, 300);
                fillTimeout('ai_auto_timeout_input', 'ai_auto_execute_timeout', 60, 5, 600);
                fillTimeout('ai_delay_seconds_input', 'ai_delay_seconds', 3, 1, 30);
                syncInteractiveTimeoutState();
                // 回填完成后再按实际值刷新清空按钮(赋值不发事件,按钮默认隐藏)
                syncClearButtons();
                stage = 'init_ui_ready';
                const engineReady = await window.pywebview.api.init_ui_ready();
                if (!timedOut && typeof engineReady === "boolean") {
                    window.onEngineReady?.(engineReady);
                }
                backfillHomeLogs();
            })(), timeout]);
            pywebviewInitReady = true;
            closeStartupOverlay();
        } catch (err) {
            reportStartupError(stage, err?.message || err);
            showStartupError(`Interface initialization failed (${stage}): ${err?.message || err}`);
            if (pywebviewInitAttempts < 3) schedulePywebviewInit(500 * pywebviewInitAttempts);
        } finally {
            clearTimeout(timeoutId);
            pywebviewInitStarted = false;
        }
    };

    window.addEventListener('pywebviewready', initializePywebview);
    initializePywebview();


    let firstLaunchAttempted = false;
    let engineFailureShown = false;

    window.onEngineReady = async (ready) => {
        const api = window.pywebview.api;
        if (ready !== true) {
            document.querySelectorAll('.toggle-switch input').forEach(toggle => toggle.disabled = false);
            if (!engineFailureShown) {
                engineFailureShown = true;
                await api.show_alert(getMsg("title_error"), getMsg("msg_engine_init_failed"), "error");
            }
            return;
        }
        if (!appState.firstLaunch || firstLaunchAttempted) return;
        firstLaunchAttempted = true;
        if (appState.configCache?.policy_status) {
            // A per-user first-run flag must never override administrator policy.
            await api.update_config('first_launch', false);
            appState.firstLaunch = false;
            if (appState.configCache.policy_status.initialized) {
                document.querySelectorAll('.toggle-switch input').forEach(toggle => { if (!toggle.dataset.pending) toggle.disabled = false; });
            }
            window.dispatchEvent(new Event('pyas-policy-refresh'));
            return;
        }

        const toggles = Array.from(document.querySelectorAll('.toggle-switch input'));
        const sequence = ["autostart_switch", "suffix_switch", "process_switch", "suspend_switch", "load_switch", "document_switch", "system_switch", "network_switch", "driver_switch", "context_switch"];
        let complete = true;
        try {
            for (const key of sequence) {
                const toggle = document.querySelector(`.toggle-switch input[data-config-key="${key}"]`);
                let enabled = false;
                try {
                    enabled = await api.update_config(key, true) === true;
                } catch (error) {
                    console.error("PYAS first launch:", error);
                }
                if (toggle) {
                    toggle.checked = enabled;
                    toggle.disabled = false;
                    if (appState.configCache) appState.configCache[key] = enabled;
                }
                complete = complete && enabled;
                await new Promise(resolve => setTimeout(resolve, 100));
            }
            if (complete) {
                complete = await api.update_config("first_launch", false) === false;
            }
            if (complete) appState.firstLaunch = false;
        } catch (error) {
            complete = false;
            console.error("PYAS first launch:", error);
        } finally {
            toggles.forEach(toggle => toggle.disabled = false);
        }
        if (!complete) {
            await api.show_alert(getMsg("title_error"), getMsg("msg_first_launch_incomplete"), "error");
        }
        await window.refreshContextMenuStatus();
        syncInteractiveTimeoutState();
        if (appState.configCache) {
            updateProtectionLights(appState.configCache);
        }
    };

});
