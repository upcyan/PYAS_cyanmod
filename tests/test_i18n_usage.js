/* 前端用到的 i18n 键必须在每种语言里都存在
   背景(2026-12-11):合并上游 3.7.6 时 msg_sel_log_export 在 11 个语言段里被一并吞掉,
   而 main.js 还在用它 —— 「日志导出」未选条目时弹窗直接显示键名本身;
   德语段(上游新增)又漏了与它同行声明的 ai_model。test_i18n_keys 只比对
   「各语言段之间是否齐平」,全语言一起丢、或末段混入文件尾部的补充块,它都看不见。
   这里反向校验:JS 里 getMsg/formatMsg 的字面量键、HTML 的 data-i18n 键,
   凡是标识符形态(key 本身不是展示文案)的,逐语言查存在性。只认标识符形态,
   是因为「以繁体原文为键」的条目本来就允许其它语言缺省。
   用法: node tests/test_i18n_usage.js */
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = process.argv[2] || path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8').replace(/^\uFEFF/, '');

const context = { window: {} };
vm.createContext(context);
vm.runInContext(read('Interface/static/js/i18n.js'), context);
const dict = context.window.AppI18n.dict;
const languages = Object.keys(dict);
assert.ok(languages.length >= 12, `语言段数量异常: ${languages.length}`);

const used = new Map();
const note = (key, where) => {
    if (!used.has(key)) used.set(key, new Set());
    used.get(key).add(where);
};
for (const file of ['Interface/static/js/main.js', 'Interface/static/js/threat.js', 'Interface/static/js/policy.js']) {
    const source = read(file);
    for (const match of source.matchAll(/\b(?:getMsg|formatMsg)\(\s*(['"])([^'"]+)\1/g)) note(match[2], path.basename(file));
}
for (const file of ['Interface/templates/index.html', 'Interface/templates/threat.html', 'Interface/templates/notify.html']) {
    const source = read(file);
    for (const match of source.matchAll(/data-i18n(?:-placeholder|-title|-aria-label|-label)?="([^"]+)"/g)) note(match[1], path.basename(file));
    for (const match of source.matchAll(/\bmessage\(\s*(?:lang\s*,\s*)?(['"])([a-z][A-Za-z0-9_]*)\1/g)) note(match[2], path.basename(file));
}

const isIdentifier = key => /^[a-z][A-Za-z0-9_]*$/.test(key);
const missing = [];
let checked = 0;
for (const [key, where] of [...used].sort()) {
    if (!isIdentifier(key)) continue;
    checked++;
    const gaps = languages.filter(name => !Object.prototype.hasOwnProperty.call(dict[name], key));
    if (gaps.length) missing.push(`${key} <- ${[...where].join(',')} 缺于: ${gaps.join(',')}`);
}

assert.deepEqual(missing, [], `以下键在某些语言下缺失,界面会直接显示键名:\n${missing.join('\n')}`);
console.log(`前端 i18n 键覆盖: PASS (${checked} 个标识符键在 ${languages.length} 种语言下齐全)`);
