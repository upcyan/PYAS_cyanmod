/* 授权应用期遮罩 UI 测试(Playwright + 本机 Edge)
   覆盖:pyas-policy-applying 事件 → 遮罩出现且带本地化文案;
        pyas-policy-applied 事件 → 遮罩隐藏;
        事件在遮罩已显示时幂等(不重复叠层)。
   背景:UAC 允许到提权窗口接管之间有数秒空窗,窗口无变化会被当成假死
   (2026-12-20 反馈);Python 侧经 document 事件驱动本遮罩。 */
const { chromium } = require('playwright');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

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
        await page.addInitScript(() => {
            const cfg = { first_launch: false, language: 'simplified_switch', theme: 'white_switch',
                version: '3.7.6-4', interactive_timeout: 30, ai_provider_mode: 'local', ai_model: '' };
            window.pywebview = { api: {
                get_config: async () => cfg, init_ui_ready: async () => true,
                report_ui_error: async () => true, get_pending_threat_count: async () => 0,
                get_context_menu_status: async () => ({ mode: 'disabled', notice: '' }),
                get_logs: async () => [], show_confirm: async () => true, show_alert: async () => true,
                update_config: async (key, value) => value,
            } };
        });
        await page.goto(`http://127.0.0.1:${server.address().port}/templates/index.html`, { timeout: 30000 });
        await page.waitForFunction(() => document.querySelector('.app-container')?.classList.contains('fade-in'), null, { timeout: 15000 });

        const overlayVisible = () => page.evaluate(() => {
            const overlay = document.getElementById('policy-apply-overlay');
            if (!overlay) return false;
            return overlay.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
        });

        // 遮罩初始不存在
        assert.equal(await overlayVisible(), false, '遮罩初始不应存在');

        // 触发 applying:遮罩出现,文案为简中本地化
        await page.evaluate(() => document.dispatchEvent(new Event('pyas-policy-applying')));
        // 渐入动画 0.22s:等动画完成再断言可见性
        await page.waitForTimeout(300);
        assert.equal(await overlayVisible(), true, 'applying 事件后遮罩必须可见');
        const title = await page.textContent('.policy-apply-title');
        assert.equal(title, '正在应用管理员设置', `标题应为本地化文案,实际: ${title}`);
        const text = await page.textContent('.policy-apply-text');
        assert.ok(text.includes('窗口会自动重新出现'), `副题应为本地化说明,实际: ${text}`);
        const spinnerUse = await page.getAttribute('.policy-apply-box .spinner use', 'href');
        assert.equal(spinnerUse, '#i-spinner', 'spinner 应复用 sprite 的 i-spinner(SMIL 动画)');
        const first = await page.evaluate(() => document.getElementById('policy-apply-overlay'));

        // 重复触发:幂等,不叠层
        await page.evaluate(() => document.dispatchEvent(new Event('pyas-policy-applying')));
        const second = await page.evaluate(() => document.getElementById('policy-apply-overlay'));
        assert.equal(first, second, '重复 applying 不得叠加遮罩');

        // 触发 applied:遮罩隐藏
        await page.evaluate(() => document.dispatchEvent(new Event('pyas-policy-applied')));
        assert.equal(await overlayVisible(), false, 'applied 事件后遮罩必须隐藏');

        assert.deepEqual(errors, [], `页面不应有 JS 错误: ${errors.join(' | ')}`);
        console.log('授权应用期遮罩: PASS (出现/本地化文案/幂等/隐藏)');
    } finally {
        if (browser) await browser.close();
        await new Promise(resolve => server.close(resolve));
    }
})().catch((error) => {
    console.error('授权应用期遮罩: FAIL', error.message);
    process.exit(1);
});
