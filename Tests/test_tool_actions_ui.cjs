/* 工具页动作 UI 测试(Playwright + 本机 Edge)
   背景(2026-12-11):合并上游 3.7.6 时 Python 侧已换成 kill_process(pid, created)
   (按创建时间核对,防 PID 复用误杀),粉碎机接口也已就位,但 main.js 里配套的几段
   没移植过来:行上不带创建时间、结束进程仍是旧调用(确认后永远无效)、粉碎机页面的
   处理函数根本没定义(一进页面就 ReferenceError)、「查看项目」同理。
   覆盖:进程管理结束进程带上创建时间 / 未选行时提示且不发请求 / 文件粉碎页进入即刷新、
        加文件走 manage_shredder / 垃圾清理「查看项目」打开所在位置 / 全程无 JS 报错。
   用法: NODE_PATH=<node_modules> node tests/test_tool_actions_ui.cjs */
const { chromium } = require('playwright');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const CREATED = '133000000000000001';

(async () => {
    const root = path.resolve(__dirname, '../Interface');
    const server = http.createServer((req, res) => {
        const file = path.resolve(root, '.' + new URL(req.url, 'http://localhost').pathname);
        if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) { res.writeHead(404); res.end(); return; }
        const mime = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml' };
        res.setHeader('Content-Type', mime[path.extname(file)] || 'application/octet-stream');
        res.end(fs.readFileSync(file));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    let browser;
    try {
        browser = await chromium.launch({
            executablePath: process.env.EDGE_EXECUTABLE || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
            headless: true,
        });
        const page = await browser.newPage({ viewport: { width: 1024, height: 720 } });
        const errors = [];
        page.on('pageerror', error => errors.push(String(error).slice(0, 200)));
        await page.addInitScript((created) => {
            const cfg = {
                first_launch: false, language: 'simplified_switch', theme: 'white_switch',
                version: '3.7.6-2', interactive_timeout: 30, ai_provider_mode: 'local',
                ai_model: '', ai_base_url: '', ai_assist_switch: false,
            };
            window.__calls = { kill: [], shred: [], open: [], alerts: [] };
            window.__processes = [{ pid: 4312, name: 'demo.exe', path: 'C:/demo/demo.exe', created }];
            window.pywebview = { api: {
                get_config: async () => cfg, init_ui_ready: async () => true,
                report_ui_error: async () => true, get_pending_threat_count: async () => 0,
                get_context_menu_status: async () => ({ mode: 'disabled', notice: '' }),
                get_logs: async () => [], show_confirm: async () => true,
                show_alert: async (title, text) => { window.__calls.alerts.push(text); return true; },
                get_process_list: async () => JSON.parse(JSON.stringify(window.__processes)),
                get_traffic_list: async () => [],
                // 后端契约:创建时间必须是十进制字符串,缺了直接拒绝(返回 False)
                kill_process: async (pid, time) => {
                    window.__calls.kill.push([pid, time]);
                    return typeof time === 'string' && /^\d+$/.test(time);
                },
                scan_system_junk: async () => [{ path: 'C:/Windows/Temp/demo.tmp', size: 4096 }],
                clean_system_junk: async () => 4096,
                scan_system_repair: async () => [],
                manage_shredder: async (action, selected) => {
                    window.__calls.shred.push([action, selected]);
                    return { items: [{ id: 'a'.repeat(32), path: 'C:/demo/secret.txt' }], completed: 0, failures: [], failure_count: 0 };
                },
                open_file_location: async (target) => { window.__calls.open.push(target); return true; },
                update_config: async (key, value) => value,
            } };
        }, CREATED);
        await page.goto(`http://127.0.0.1:${server.address().port}/templates/index.html`, { timeout: 30000, waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => document.querySelector('.app-container')?.classList.contains('fade-in'), null, { timeout: 15000 });

        const openTool = async (target) => {
            await page.evaluate((id) => { window.switchPage('tool_window'); }, target);
            await page.$eval(`.list-item[data-target="${target}"]`, el => el.click());
        };
        const choose = (selectId, value) => page.$eval(`#${selectId}`, (el, val) => {
            el.value = val;
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }, value);
        const calls = () => page.evaluate(() => JSON.parse(JSON.stringify(window.__calls)));

        // 1. 进程管理:结束进程必须带上该行的创建时间
        await openTool('taskmgr_window');
        await page.waitForSelector('#taskmgr_window .manage-list-item input[type="checkbox"]');
        const row = await page.$eval('#taskmgr_window .manage-list-item input[type="checkbox"]', el => ({ value: el.value, created: el.dataset.created }));
        assert.equal(row.value, '4312');
        assert.equal(row.created, CREATED, '进程行必须带上创建时间,后端只认「pid + 创建时间」');
        await page.$eval('#taskmgr_window .manage-list-item input[type="checkbox"]', el => el.click());
        await choose('taskmgr_select', 'end');
        await page.waitForTimeout(200);
        let state = await calls();
        assert.deepEqual(state.kill, [[4312, CREATED]], '结束进程应按 (pid, 创建时间) 调用后端');
        assert.deepEqual(state.alerts, [], '已选行时不应弹「请先选择项目」');

        // 2. 取消勾选后再点动作:提示并直接返回,不发结束请求(网格会记住勾选,先清掉)
        await page.$eval('#taskmgr_window .manage-list-item input[type="checkbox"]', el => el.click());
        assert.equal(await page.$eval('#taskmgr_window .manage-list-item input[type="checkbox"]', el => el.checked), false,
            '点击后行应回到未勾选态');
        await choose('taskmgr_select', 'end');
        await page.waitForTimeout(200);
        state = await calls();
        assert.equal(state.kill.length, 1, '未选行时不应再发起结束进程');
        assert.equal(state.alerts.length, 1, `未选行时应提示一次,实际: ${JSON.stringify(state.alerts)}`);
        assert.ok(state.alerts[0].includes('勾选'), `提示文案应为「请先勾选项目」,实际: ${state.alerts[0]}`);

        // 3. 文件粉碎:进入页面即刷新列表,加文件走 manage_shredder
        await openTool('shredder_window');
        await page.waitForSelector('#shredder_window .manage-list-item');
        state = await calls();
        assert.deepEqual(state.shred, [['list', []]], '进入粉碎页应拉取一次文件列表');
        const shredText = await page.textContent('#shredder_window');
        assert.ok(shredText.includes('secret.txt'), `粉碎列表应渲染后端返回的文件,实际: ${shredText}`);
        await choose('shredder_select', 'add_file');
        await page.waitForTimeout(200);
        state = await calls();
        assert.deepEqual(state.shred[state.shred.length - 1], ['add_file', []], '「新增文件」应交给 manage_shredder');

        // 4. 垃圾清理:「查看项目」打开所在位置(此前因函数缺失点了没反应;该表默认全勾选)
        await openTool('junk_window');
        await page.waitForSelector('#junk_window .manage-list-item input[type="checkbox"]:checked');
        await choose('junk_select', 'view');
        await page.waitForTimeout(200);
        state = await calls();
        assert.deepEqual(state.open, ['C:/Windows/Temp/demo.tmp'], '「查看项目」应打开条目所在位置');

        assert.deepEqual(errors, [], `页面不应有 JS 错误: ${errors.join(' | ')}`);
        console.log('工具页动作: PASS (结束进程带创建时间/未选行提示/粉碎页刷新与新增/查看项目/无 JS 错误)');
    } finally {
        if (browser) await browser.close();
        await new Promise(resolve => server.close(resolve));
    }
})().catch((error) => {
    console.error('工具页动作: FAIL', error.message);
    process.exit(1);
});
