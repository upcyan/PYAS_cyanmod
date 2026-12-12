/* 样式表完整性 UI 测试(Playwright + 本机 Edge)
   背景(2026-12-11):合并上游 3.7.6 时 style.css 有一条规则丢了收尾的 },浏览器把后面
   一千多行当成坏声明整体丢弃 —— 467 条规则只剩 6 条:标题栏/侧栏散架、.hidden 不再生效、
   更新弹窗退化成摊在页面上的纯文本。总花括号数仍是配平的,逐字符数括号查不出来;
   这里拿「源码里的规则块数」对「浏览器真正解析出的规则数」,少一块就红,并钉住几处
   界面依赖的最终样式,失败时一眼能看出是哪块散了。
   用法: NODE_PATH=<node_modules> node tests/test_css_parse_ui.cjs */
const { chromium } = require('playwright');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// 源码里的规则块数:跳过注释与字符串后数 `{`。每个 `{` 对应 CSSOM 里的一个规则对象
// (样式规则、@media、@keyframes 及其关键帧、@font-face 等各算一个)
const countSourceBlocks = (css) => {
    let blocks = 0;
    let quote = '';
    for (let i = 0; i < css.length; i++) {
        const ch = css[i];
        if (quote) {
            if (ch === '\\') i++;
            else if (ch === quote) quote = '';
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === '/' && css[i + 1] === '*') {
            const end = css.indexOf('*/', i + 2);
            i = end < 0 ? css.length : end + 1;
        } else if (ch === '{') {
            blocks++;
        }
    }
    return blocks;
};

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
        await page.addInitScript(() => {
            window.pywebview = { api: {} };
        });
        await page.goto(`http://127.0.0.1:${server.address().port}/templates/threat.html`, { timeout: 30000, waitUntil: 'domcontentloaded' });
        // threat.html 同时挂了主样式表和告警窗样式表,一页就能把两份都对上
        const parsed = await page.evaluate(() => {
            const count = (rules) => Array.from(rules).reduce((sum, rule) => sum + 1 + (rule.cssRules ? count(rule.cssRules) : 0), 0);
            const byName = {};
            for (const sheet of document.styleSheets) {
                const name = decodeURIComponent(sheet.href.split('/').pop());
                byName[name] = (byName[name] || 0) + count(sheet.cssRules);
            }
            return byName;
        });
        for (const [file, name] of [['static/css/style.css', 'style.css'], ['static/css/threat.css', 'threat.css']]) {
            const source = countSourceBlocks(fs.readFileSync(path.join(root, file), 'utf8'));
            assert.ok(source > 100, `${file} 源码块数异常: ${source}`);
            assert.equal(parsed[name], source,
                `${name} 浏览器只解析出 ${parsed[name]} 条规则,源码有 ${source} 块 —— 多半是哪条规则少了收尾的 },后面被整体丢弃`);
        }

        // 更新弹窗只在主页面里,样式断言换到 index.html 上做
        await page.goto(`http://127.0.0.1:${server.address().port}/templates/index.html`, { timeout: 30000, waitUntil: 'domcontentloaded' });
        await page.waitForFunction(() => document.getElementById('update_modal'), null, { timeout: 15000 });
        const styles = await page.evaluate(() => {
            const header = document.querySelector('.navigate-window');
            const modal = document.getElementById('update_modal');
            const changelog = document.getElementById('update_modal_changelog');
            const probe = document.createElement('div');
            probe.className = 'hidden';
            document.body.appendChild(probe);
            const out = {
                headerDisplay: getComputedStyle(header).display,
                headerHeight: getComputedStyle(header).height,
                hiddenDisplay: getComputedStyle(probe).display,
                overlayPosition: modal ? getComputedStyle(modal).position : null,
                changelogMaxHeight: changelog ? getComputedStyle(changelog).maxHeight : null,
            };
            probe.remove();
            return out;
        });
        assert.equal(styles.headerDisplay, 'flex', '标题栏应是 flex 布局(散架时退化成 block)');
        assert.equal(styles.headerHeight, '44px', '标题栏高度应为 44px');
        assert.equal(styles.hiddenDisplay, 'none', '.hidden 必须隐藏元素,否则弹窗等内容会直接摊在页面上');
        assert.equal(styles.overlayPosition, 'fixed', '更新弹窗应是覆盖全窗的固定层');
        assert.equal(styles.changelogMaxHeight, '180px', '更新说明框应限高 180px 内部滚动');

        console.log(`样式表完整性: PASS (style.css ${parsed['style.css']} 条 / threat.css ${parsed['threat.css']} 条全部解析,标题栏/隐藏/弹窗样式到位)`);
    } finally {
        if (browser) await browser.close();
        await new Promise(resolve => server.close(resolve));
    }
})().catch((error) => {
    console.error('样式表完整性: FAIL', error.message);
    process.exit(1);
});
