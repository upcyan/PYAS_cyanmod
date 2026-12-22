"""行为防护:渐进监控 + 紧急卷影副本 + 行为回滚。

为什么这样设计
--------------
docs/behavior-defense.md 的边界在此同样成立:ETW 只知道「谁在何时动了哪个
文件」,不保存内容。用户态能做的内容留存是 VSS 卷影副本 —— 在进程改写行为
升级(同进程 10 秒窗口内改写多个文档类文件,但未到勒索阈值)时,抢在加密
蔓延之前对所在卷做一份快照;之后若该进程触发勒索告警,把快照里这些文件的
原样恢复回去,并把它新建的文件移入隔离目录。

分级(渐进):
  L1 关注  —— 记台账,不动作;
  L2 升级  —— 同进程窗口内 ≥L2_THRESHOLD 个不同文档类文件 → 紧急快照
              (每卷冷却 L2_SNAPSHOT_COOLDOWN 秒,避免频繁建卷);
  L3 告警  —— ≥L3_THRESHOLD(即 PYAS_ETW.BurstHeuristic 的勒索阈值)→
              既有托盘告警;若 behavior_auto_rollback 开启则自动回滚。

回滚的边界(诚实声明):
  - 只恢复快照之后被该进程改写/删除的文件;快照前已存在的加密无能为力。
  - ACL/ADS/硬链接等元数据不还原(见 behavior-defense.md),copy2 尽力保留
    时间戳与只读位。
  - 快照上下文 ClientAccessible 需要管理员 + VSS 服务;System Restore 被
    禁用的卷可能创建失败 —— 失败会记日志,告警链路不受影响。
  - 自动回滚默认关(behavior_auto_rollback):恢复操作本身有把合法批量写入
    (如网盘首次同步)打回旧版本的风险,必须显式开启。

结构
----
TouchedFilesLedger  每进程改写台账(回滚的依据),纯内存、有界。
VssSnapshotManager  卷影副本的创建/替换/查询(PowerShell Invoke-CimMethod,
                    JSON 落盘回传,与自启动 UAC 同一套模式);runner 可注入。
BehaviorMixin       宿主集成:写事件入口、L2 触发快照、L3 触发回滚。
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from collections import OrderedDict

logger = logging.getLogger("PYAS.Behavior")

from PYAS_ETW import BurstHeuristic

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

L2_THRESHOLD = 8
L2_WINDOW_SECONDS = 10.0
L2_SNAPSHOT_COOLDOWN_SECONDS = 600.0
# 创建超时(PowerShell 120s)+ 设备解析重试(约 10s)之上留裕量
INFLIGHT_WINDOW_SECONDS = 180.0
# 巡检连续确认「失账」的轮数:达到即把该 ID 移出台账并终止告警循环。
# VSS 差异区满会正常淘汰最老副本,不消账则同一条失账每 5 分钟重告一次、
# 永不停止(2026-11-06 实测连刷 140+ 条 WARN)。首轮即告警,不延迟响应。
MISS_PRUNE_ROUNDS = 3

ROLLBACK_TTL_SECONDS = 1800.0
LEDGER_MAX_PER_PID = 512
LEDGER_MAX_PIDS = 64
ROLLBACK_STAGING_DIRNAME = "BehaviorRollback"

# 动作名(i18n.js 有对应词条,契约测试强制)
ACTION_DEFENSE = "Behavior Defense"
ACTION_SNAPSHOT = "Behavior Snapshot"
ACTION_ROLLBACK = "Behavior Rollback"

BEHAVIOR_LOG_TEXTS = {
    "manual_rollback": {
        "traditional_switch": "手動回滾進程 {0}:還原 {1} 個文件,隔離 {2} 個,失敗 {3} 個",
        "simplified_switch": "手动回滚进程 {0}:还原 {1} 个文件,隔离 {2} 个,失败 {3} 个",
        "english_switch": "Manual rollback for process {0}: restored {1}, quarantined {2}, failed {3}",
        "japanese_switch": "プロセス {0} を手動ロールバック: {1} 件復元、{2} 件隔離、{3} 件失敗",
        "korean_switch": "프로세스 {0} 수동 롤백: {1}개 복원, {2}개 격리, {3}개 실패",
        "french_switch": "Restauration manuelle du processus {0} : {1} restaurés, {2} mis en quarantaine, {3} échoués",
        "spanish_switch": "Reversión manual del proceso {0}: {1} restaurados, {2} en cuarentena, {3} fallidos",
        "hindi_switch": "प्रोसेस {0} मैनुअल रोलबैक: {1} पुनर्स्थापित, {2} क्वारंटाइन, {3} विफल",
        "arabic_switch": "استرجاع يدوي للعملية {0}: تمت استعادة {1}، وحُجر {2}، وفشل {3}",
        "russian_switch": "Ручная операция отката процесса {0}: восстановлено {1}, в карантине {2}, ошибок {3}",
        "slovenian_switch": "Ročno povrnitev procesa {0}: obnovljenih {1}, v karanteni {2}, spodletelih {3}",
    },
    "snapshot_deleted": {
        "traditional_switch": "已刪除卷影副本（{0}）",
        "simplified_switch": "已删除卷影副本（{0}）",
        "english_switch": "Shadow copy deleted ({0})",
        "japanese_switch": "シャドウコピーを削除しました（{0}）",
        "korean_switch": "섀도 복사본을 삭제했습니다({0})",
        "french_switch": "Copie instantanée supprimée ({0})",
        "spanish_switch": "Copia instantánea eliminada ({0})",
        "hindi_switch": "शैडो कॉपी हटाई गई ({0})",
        "arabic_switch": "تم حذف النسخة الظلية ({0})",
        "russian_switch": "Теневая копия удалена ({0})",
        "slovenian_switch": "Senčna kopija izbrisana ({0})",
    },
    "file_restored": {
        "traditional_switch": "已從卷影副本恢復： {0}",
        "simplified_switch": "已从卷影副本恢复： {0}",
        "english_switch": "Restored from shadow copy: {0}",
        "japanese_switch": "シャドウコピーから復元しました： {0}",
        "korean_switch": "섀도 복사본에서 복원했습니다: {0}",
        "french_switch": "Fichier restauré depuis la copie instantanée : {0}",
        "spanish_switch": "Archivo restaurado desde la copia instantánea: {0}",
        "hindi_switch": "शैडो कॉपी से पुनर्स्थापित: {0}",
        "arabic_switch": "تمت الاستعادة من النسخة الظلية: {0}",
        "russian_switch": "Восстановлено из теневой копии: {0}",
        "slovenian_switch": "Obnovljeno iz senčne kopije: {0}",
    },
    "snapshot_created": {
        "traditional_switch": "已建立緊急卷影副本（{0}），該進程改寫異常升級時可回滾",
        "simplified_switch": "已建立紧急卷影副本（{0}），该进程改写异常升级时可回滚",
        "english_switch": "Emergency shadow copy created on {0} for potential rollback",
        "japanese_switch": "緊急シャドウコピーを作成しました（{0}）。ロールバックに使用できます",
        "korean_switch": "긴급 섀도 복사본을 생성했습니다({0}). 롤백에 사용할 수 있습니다",
        "french_switch": "Copie instantanée d'urgence créée sur {0}, disponible pour restauration",
        "spanish_switch": "Copia instantánea de emergencia creada en {0}, disponible para revertir",
        "hindi_switch": "{0} पर आपातकालीन शैडो कॉपी बनाई गई, रोलबैक हेतु उपलब्ध",
        "arabic_switch": "تم إنشاء نسخة ظلية طارئة على {0}، متاحة للتراجع",
        "russian_switch": "Создана экстренная теневая копия на {0}, доступна для отката",
        "slovenian_switch": "Ustvarjena nujna senčna kopija na {0}, na voljo za vračanje",
    },
    "snapshot_failed": {
        "traditional_switch": "緊急卷影副本建立失敗： {0}",
        "simplified_switch": "紧急卷影副本创建失败： {0}",
        "english_switch": "Emergency shadow copy failed: {0}",
        "japanese_switch": "緊急シャドウコピーの作成に失敗: {0}",
        "korean_switch": "긴급 섀도 복사본 생성 실패: {0}",
        "french_switch": "Échec de la copie instantanée d'urgence : {0}",
        "spanish_switch": "Error en la copia instantánea de emergencia: {0}",
        "hindi_switch": "आपातकालीन शैडो कॉपी विफल: {0}",
        "arabic_switch": "فشلت النسخة الظلية الطارئة: {0}",
        "russian_switch": "Ошибка экстренной теневой копии: {0}",
        "slovenian_switch": "Nujna senčna kopija ni uspela: {0}",
    },
    "requires_etw": {
        "traditional_switch": "需要進程溯源（ETW）資料來源，行為防護未啟用",
        "simplified_switch": "需要进程溯源（ETW）数据源，行为防护未启用",
        "english_switch": "Behavior defense needs the attribution (ETW) source; not enabled",
        "japanese_switch": "プロセス追跡（ETW）のデータソースが必要のため、ビヘイビア防御は有効化できませんでした",
        "korean_switch": "프로세스 추적(ETW) 데이터 소스가 필요하여 행동 방어를 활성화하지 못했습니다",
        "french_switch": "La défense comportementale requiert la source de traçage (ETW) ; non activée",
        "spanish_switch": "La defensa conductual requiere la fuente de rastreo (ETW); no se activó",
        "hindi_switch": "व्यवहार रक्षा हेतु प्रक्रिया ट्रेसिंग (ETW) स्रोत आवश्यक; सक्षम नहीं हुई",
        "arabic_switch": "تحتاج الحماية السلوكية إلى مصدر التتبع (ETW)؛ لم تُفعّل",
        "russian_switch": "Поведенческой защите нужен источник трассировки (ETW); не включена",
        "slovenian_switch": "Vedenjska zaščita potrebuje vir sledenja (ETW); ni omogočena",
    },
    "etw_source_lost": {
        "traditional_switch": "資料來源（進程溯源）已關閉，行為防護暫停生效",
        "simplified_switch": "数据源（进程溯源）已关闭，行为防护暂停生效",
        "english_switch": "Behavior defense dormant: the attribution (ETW) source was turned off",
        "japanese_switch": "データソース（プロセス追跡）がオフのため、ビヘイビア防御は一時停止中です",
        "korean_switch": "데이터 소스(프로세스 추적)가 꺼져 행동 방어가 일시 중지되었습니다",
        "french_switch": "Défense comportementale en veille : la source de traçage (ETW) a été désactivée",
        "spanish_switch": "Defensa conductual en pausa: se desactivó la fuente de rastreo (ETW)",
        "hindi_switch": "व्यवहार रक्षा निष्क्रिय: प्रक्रिया ट्रेसिंग (ETW) स्रोत बंद कर दिया गया",
        "arabic_switch": "الحماية السلوكية موقوفة: أُغلق مصدر التتبع (ETW)",
        "russian_switch": "Поведенческая защита приостановлена: источник трассировки (ETW) отключён",
        "slovenian_switch": "Vedenjska zaščita v mirovanju: vir sledenja (ETW) je izklopljen",
    },
    "rollback_summary": {
        "traditional_switch": "已回滾 {0} 個檔案，隔離 {1} 個新檔案，跳過 {2} 個，失敗 {3} 個",
        "simplified_switch": "已回滚 {0} 个文件，隔离 {1} 个新文件，跳过 {2} 个，失败 {3} 个",
        "english_switch": "Restored {0} files, quarantined {1}, skipped {2}, failed {3}",
        "japanese_switch": "{0} 件をロールバック、{1} 件を隔離、{2} 件をスキップ、{3} 件失敗",
        "korean_switch": "{0}개 복원, {1}개 격리, {2}개 건너뜀, {3}개 실패",
        "french_switch": "{0} fichiers restaurés, {1} mis en quarantaine, {2} ignorés, {3} échecs",
        "spanish_switch": "{0} archivos restaurados, {1} en cuarentena, {2} omitidos, {3} fallos",
        "hindi_switch": "{0} फ़ाइलें पुनर्स्थापित, {1} संगरुध, {2} छोड़ी गईं, {3} विफल",
        "arabic_switch": "تمت استعادة {0} ملفًا، وعزل {1}، وتخطي {2}، وفشل {3}",
        "russian_switch": "Восстановлено {0}, изолировано {1}, пропущено {2}, ошибок {3}",
        "slovenian_switch": "Obnovljenih {0}, v karanteno {1}, preskočenih {2}, neuspešnih {3}",
    },
    "rollback_no_snapshot": {
        "traditional_switch": "沒有可用的緊急卷影副本，無法回滾",
        "simplified_switch": "没有可用的紧急卷影副本，无法回滚",
        "english_switch": "No emergency shadow copy available; rollback impossible",
        "japanese_switch": "利用可能な緊急シャドウコピーがなく、ロールバックできません",
        "korean_switch": "사용 가능한 긴급 섀도 복사본이 없어 롤백할 수 없습니다",
        "french_switch": "Aucune copie instantanée d'urgence disponible ; restauration impossible",
        "spanish_switch": "No hay copia instantánea de emergencia; no se puede revertir",
        "hindi_switch": "कोई आपातकालीन शैडो कॉपी उपलब्ध नहीं; रोलबैक असंभव",
        "arabic_switch": "لا توجد نسخة ظلية طارئة؛ التراجع مستحيل",
        "russian_switch": "Нет экстренной теневой копии; откат невозможен",
        "slovenian_switch": "Ni nujne senčne kopije; vračanje ni mogoče",
    },
}


def _now() -> float:
    return time.monotonic()


# ---------------------------------------------------------------------------
# 台账:每进程改写了哪些文件(回滚依据)
# ---------------------------------------------------------------------------


class TouchedFilesLedger:
    """按进程记录「何时改了哪个文件」,内存有界,过期即清。

    只存行为防护关心的文档类文件;回滚时按「快照建立之后」过滤。
    """

    def __init__(
        self,
        ttl_seconds: float = ROLLBACK_TTL_SECONDS,
        max_per_pid: int = LEDGER_MAX_PER_PID,
        max_pids: int = LEDGER_MAX_PIDS,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_per_pid = max_per_pid
        self._max_pids = max_pids
        self._lock = threading.Lock()
        # pid -> OrderedDict[path -> 最近一次改写时刻]
        self._entries: dict[int, OrderedDict[str, float]] = {}

    def record(self, pid: int, path: str, now: float | None = None) -> None:
        stamp = _now() if now is None else now

        with self._lock:
            paths = self._entries.get(pid)

            if paths is None:
                paths = OrderedDict()
                self._entries[pid] = paths

            paths[path] = stamp
            paths.move_to_end(path)

            while len(paths) > self._max_per_pid:
                paths.popitem(last=False)

            while len(self._entries) > self._max_pids:
                self._entries.pop(next(iter(self._entries)), None)

    def files_since(self, pid: int, since: float, drive: str, now: float | None = None) -> list[str]:
        """该进程在 since 之后改写、且位于指定盘符的去重路径(最近改写的靠后)。"""
        cutoff = _now() if now is None else now

        with self._lock:
            paths = self._entries.get(pid)

            if not paths:
                return []

            result = []

            for path, stamp in paths.items():
                if stamp < since or stamp > cutoff:
                    continue

                if not drive or not path.startswith(drive[:2]):
                    continue

                if path not in result:
                    result.append(path)

            return result

    def forget(self, pid: int) -> None:
        with self._lock:
            self._entries.pop(pid, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


# ---------------------------------------------------------------------------
# VSS 卷影副本管理
# ---------------------------------------------------------------------------

# vssadmin 输出按系统语言本地化,字段名不可依赖;唯一稳定的是三个 token:
# 裸 GUID(卷影/集合 ID)、\\?\Volume{guid}(卷 GUID,须排除)、GLOBALROOT 设备路径。
# 注意前缀是两个反斜杠:少写一个 search 仍会命中,但捕获组会缺首个反斜杠。
_SHADOW_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                             r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_SHADOW_VOLUME_RE = re.compile(r"\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}", re.IGNORECASE)
_SHADOW_DEVICE_RE = re.compile(r"\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+")


def parse_vssadmin_shadows(text: str) -> dict[str, str]:
    """解析 `vssadmin list shadows` 输出 → {去括号小写卷影 ID: 设备路径}。

    逐行配对:裸 GUID 行记为当前候选(卷 GUID 行跳过),GLOBALROOT 行与
    最近一个候选配对 —— 官方布局中设备路径总在卷影 ID 之后、卷 GUID 之间
    不隔着设备行,集合头 GUID 会被随后的卷影 ID 行覆盖,配对不受影响。
    """
    devices: dict[str, str] = {}
    current: str | None = None

    for line in text.splitlines():
        if _SHADOW_VOLUME_RE.search(line):
            continue

        if _SHADOW_DEVICE_RE.search(line) and current:
            devices[current] = _SHADOW_DEVICE_RE.search(line).group(0)
            current = None
            continue

        match = _SHADOW_GUID_RE.search(line)

        if match:
            current = match.group(0).strip("{}").lower()

    return devices


def list_shadow_devices() -> dict[str, str]:
    """枚举系统全部卷影副本的 ID→设备映射(需提权;客户端 SKU 可用)。"""
    completed = subprocess.run(
        ["vssadmin", "list", "shadows"],
        capture_output=True,
        timeout=90,
        text=True,
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return parse_vssadmin_shadows(completed.stdout or "")


_STORAGE_PAIR_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(%|[KMGTP]?B)(?![\w.])", re.IGNORECASE)
_STORAGE_DRIVE_RE = re.compile(r"\(([A-Za-z]:)\)")


def parse_vssadmin_shadowstorage(text: str) -> list[dict]:
    """解析 `vssadmin list shadowstorage` → [{drive, used, allocated, max}]。

    字段名随系统语言本地化,不可依赖;块内三行的相对顺序(已使用→已分配→
    上限)与括号数值格式稳定。上限行形如 "10% (18.4 GB)",百分比在前、
    字节在后,合并展示。
    """
    rows: list[dict] = []
    drive: str | None = None
    lines: list[list[tuple[str, str]]] = []

    def flush():
        nonlocal drive, lines

        if drive and lines:

            def pair_text(pair):
                return f"{pair[0]} {pair[1]}"

            row = {"drive": drive, "used": "-", "allocated": "-", "max": "-"}
            row["used"] = pair_text(lines[0][0]) if lines[0] else "-"

            if len(lines) > 1 and lines[1]:
                row["allocated"] = pair_text(lines[1][0])

            if len(lines) > 2 and lines[2]:
                # 上限行含百分比与字节两对;百分比在前,字节在后
                pairs = lines[2]
                percent = next((p[0] + p[1] for p in pairs if p[1] == "%"), None)
                size = next((pair_text(p) for p in pairs if p[1] != "%"), None)
                row["max"] = size or percent or "-"
                if size and percent:
                    row["max"] = f"{size} ({percent})"

            rows.append(row)

        drive = None
        lines = []

    for line in (text or "").splitlines():
        if _STORAGE_DRIVE_RE.search(line) and ("Volume{" in line or "卷" in line or ":" in line):
            flush()
            match = _STORAGE_DRIVE_RE.search(line)
            drive = match.group(1).upper()
            continue

        if drive is not None:
            pairs = _STORAGE_PAIR_RE.findall(line)

            if pairs:
                lines.append(pairs)

    flush()
    return rows


def list_shadow_storage():
    """各卷卷影存储占用(vssadmin,需管理员)。

    返回 (rows, error):error 为 None=成功 / "elevated_required"=当前进程
    非管理员(vssadmin 全部子命令都需要管理员,直接判定,不白跑子进程)/
    "query_failed"=vssadmin 异常退出(带退出码与 stderr 摘要进日志,失败
    必须可见 —— 此前静默吞成空列表,前端只见一排「-」,无从排查)。
    """
    from PYAS_ETW import is_elevated

    if not is_elevated():
        return ([], "elevated_required")

    try:
        completed = subprocess.run(
            ["vssadmin", "list", "shadowstorage"],
            capture_output=True,
            timeout=90,
            text=True,
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        logger.warning("shadow storage query crashed", exc_info=True)
        return ([], "query_failed")

    if completed.returncode != 0:
        logger.warning(
            "shadow storage query failed: exit=%s stderr=%s",
            completed.returncode,
            (completed.stderr or "")[-200:].strip(),
        )
        return ([], "query_failed")

    return (parse_vssadmin_shadowstorage(completed.stdout or ""), None)


def _read_result_file(result_file: str):
    """读取 PowerShell 结果文件 → (payload, error_text)。

    正常路径写 JSON 字典;catch 分支写纯文本错误(原样回传做诊断)。
    """
    if not os.path.exists(result_file):
        return ({}, "result file not written")

    with open(result_file, "r", encoding="utf-8-sig") as stream:
        content = stream.read().strip()

    try:
        loaded = json.loads(content)

        if isinstance(loaded, dict):
            return (loaded, "")

        return ({}, str(loaded)[:200])
    except ValueError:
        return ({}, content[:200])


class VssSnapshotManager:
    """每卷保留最近 N 份「紧急快照」(默认 3),超出才删最旧的。

    runner/device_lister/delete_hook 可注入:测试给假件,不碰 PowerShell
    与 vssadmin。
    状态 v2:drive -> {"last_attempt", "history":[{id,device,created,
    created_wall}, ...]}(新→旧);v1 平铺形态在加载时迁移为单元素 history。
    """

    def __init__(self, state_path: str, runner=None, cooldown_seconds: float = L2_SNAPSHOT_COOLDOWN_SECONDS,
                 device_lister=None, resolve_retries: int = 3, resolve_delay: float = 3.0,
                 history_keep: int = 3, miss_prune_rounds: int = MISS_PRUNE_ROUNDS,
                 delete_hook=None) -> None:
        self._state_path = state_path
        self._runner = runner or self._run_powershell
        self._delete_hook = delete_hook or self._vssadmin_delete
        self._device_lister = device_lister or list_shadow_devices
        self._resolve_retries = max(1, resolve_retries)
        self._resolve_delay = resolve_delay
        self._cooldown = cooldown_seconds
        self._history_keep = max(1, int(history_keep))
        self._miss_prune_rounds = max(1, int(miss_prune_rounds))
        self._lock = threading.Lock()
        self.last_error = ""
        self._snapshots: dict[str, dict] = {}
        # 创建中的卷 -> 开始时刻(monotonic):并发护栏,VSS 不接受并行创建
        self._inflight: dict[str, float] = {}
        self._load_state()
        self._purge_stale_results()

    # -- 公共接口 ----------------------------------------------------------

    def _newest_with_device(self, entry: dict) -> dict | None:
        for item in entry.get("history", []):
            if item.get("device"):
                return item

        return None

    def create_if_due(self, drive: str, now: float | None = None):
        """冷却期内直接返回现有快照;到期才真正建新的。

        返回 (状态, 设备路径):created=新建成功 / existing=冷却期复用 /
        cooldown=上次失败还在冷却或创建仍在进行 / failed=本次失败。设备仅在
        前两种非 None。冷却期与复用都不产生日志 —— 只有真实尝试才有资格写日志。
        """
        stamp = _now() if now is None else now
        drive = drive[:2].upper()

        with self._lock:
            existing = self._snapshots.get(drive)

            if existing and stamp - existing.get("last_attempt", 0.0) < self._cooldown:
                newest = self._newest_with_device(existing)

                if newest:
                    return ("existing", newest.get("device"))

                return ("cooldown", None)

            # 另一次创建还在跑(或其宿主线程已死未超时):VSS 会以
            # return=9 拒绝并行创建,直接按冷却处理,不打日志
            started = self._inflight.get(drive)

            if started is not None and stamp - started < INFLIGHT_WINDOW_SECONDS:
                return ("cooldown", None)

            self._inflight[drive] = stamp
            self._snapshots.setdefault(drive, {"last_attempt": stamp, "history": []})
            self._snapshots[drive]["last_attempt"] = stamp

        try:
            device = self._create(drive, stamp)
        finally:
            with self._lock:
                self._inflight.pop(drive, None)

        return (("created", device) if device else ("failed", None))

    def device_for(self, drive: str) -> str | None:
        with self._lock:
            entry = self._snapshots.get(drive[:2].upper())
            newest = self._newest_with_device(entry) if entry else None
            return newest.get("device") if newest else None

    def created_stamp(self, drive: str) -> float | None:
        with self._lock:
            entry = self._snapshots.get(drive[:2].upper())
            newest = self._newest_with_device(entry) if entry else None
            return newest.get("created") if newest else None

    def version_count(self, drive: str) -> int:
        with self._lock:
            entry = self._snapshots.get(drive[:2].upper())
            return len([i for i in (entry or {}).get("history", []) if i.get("device")])

    def drives(self) -> list[tuple[str, str | None, float | None, float]]:
        """[(drive, device, created, created_wall), ...] 取每卷最新一份 —
        created 为 None 表示重启前的旧快照(不可用于回滚)。"""
        with self._lock:
            rows = []

            for drive, entry in self._snapshots.items():
                newest = self._newest_with_device(entry)

                if newest:
                    rows.append((drive, newest.get("device"),
                                 newest.get("created"), newest.get("created_wall", 0)))

            return rows

    def delete_snapshot(self, drive: str) -> bool:
        """删除指定卷的全部快照(用户主动清理入口)。"""
        with self._lock:
            entry = self._snapshots.get(drive[:2].upper())
            shadow_ids = [i.get("id") for i in (entry or {}).get("history", []) if i.get("id")]

        if not shadow_ids:
            return False

        ok = all(self._delete_by_id(sid) for sid in shadow_ids)

        with self._lock:
            self._snapshots.pop(drive[:2].upper(), None)

        self._save_state()
        return ok

    @staticmethod
    def snapshot_path(device: str, dos_path: str) -> str:
        """C:\\a\\b.doc → <device>\\a\\b.doc(快照内同一路径)。"""
        rel = dos_path[2:].lstrip("\\") if len(dos_path) > 2 else dos_path.lstrip("\\")
        return device.rstrip("\\") + "\\" + rel

    # -- 快照创建:CIM 与 WMI v1 两条代码路径互为后备 ------------------------
    # 客户端 SKU 的 vssadmin 没有 create 命令(Server 专属,已实测「无效命令」)

    def _create(self, drive: str, stamp: float) -> str | None:
        """先创建拿 ID,再独立解析设备名。

        实测(Win11 26300,提权):两条路径的 Create 都成功返回 ShadowID,
        失败的从来是脚本内紧接着的「按 ID 查 Win32_ShadowCopy」(枚举滞后,
        三连过滤全空)—— 且失败时 catch 会把结果文件覆盖成错误文本,连已
        创建成功的 ID 一起丢掉,快照成了无人纳管的孤儿。因此脚本只负责创建
        并落盘 ID,设备名由 vssadmin 解析(带重试),两层互不拖累。
        """
        diagnostics = []
        shadow_id = None

        for method in ("cim", "wmi"):
            shadow_id, diagnostic = self._create_only(method, drive)

            if shadow_id:
                break

            diagnostics.append(f"{method}: {diagnostic}")

        if not shadow_id:
            self.last_error = "; ".join(diagnostics)
            logger.warning("VSS snapshot failed: %s", self.last_error)
            return None

        device = self._resolve_device(shadow_id)

        if not device:
            bare = shadow_id.strip("{}")
            self.last_error = (f"created shadow {bare} but device name unresolved"
                               f" after {self._resolve_retries} listing attempts")

        new_item = {"id": shadow_id.strip("{}"), "device": device,
                    "created": stamp if device else None, "created_wall": time.time()}
        evicted = []

        with self._lock:
            entry = self._snapshots.setdefault(drive, {"last_attempt": stamp, "history": []})
            entry["history"].insert(0, new_item)

            # 超出保留份数:最旧的从纳管中剔除并删除(失败不影响新快照)
            while len(entry["history"]) > self._history_keep:
                evicted.append(entry["history"].pop())

        for item in evicted:
            if item.get("id"):
                self._delete_by_id(item["id"])

        self._save_state()

        if device:
            self.last_error = ""

        return device

    def _create_only(self, method: str, drive: str):
        """只执行创建并回传 ShadowID;返回 (id, 诊断)。"""
        result_file = os.path.join(
            os.path.dirname(self._state_path), f"pyas_vss_{uuid.uuid4().hex}.json"
        )

        if method == "cim":
            body = ("$r=Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create "
                    "-Arguments @{Volume='" + drive + "\\';Context='ClientAccessible'};")
        else:
            body = ("$r=(Get-WmiObject -List Win32_ShadowCopy).Create('" + drive + "\\', 'ClientAccessible');")

        script = (
            "$ErrorActionPreference='Stop';"
            "$p='" + result_file.replace("'", "''") + "';"
            "try{" + body +
            "if($r.ReturnValue -ne 0){throw ('return='+$r.ReturnValue)}"
            "@{id=$r.ShadowID}|ConvertTo-Json -Compress|Set-Content -LiteralPath $p -Encoding UTF8"
            "}catch{$_.Exception.Message|Set-Content -LiteralPath $p -Encoding UTF8;exit 1}"
        )

        try:
            ok, _ = self._runner(script, result_file)
            payload, error_text = _read_result_file(result_file)
            sid = payload.get("id")

            if sid:
                return (str(sid), "")

            return (None, error_text
                    or ("powershell exited nonzero" if not ok else "no id returned"))
        finally:
            try:
                if os.path.exists(result_file):
                    os.remove(result_file)
            except OSError:
                pass

    def _resolve_device(self, shadow_id: str) -> str | None:
        """按 ID 找设备路径;枚举有滞后,失败间隔重试。"""
        bare = shadow_id.strip("{}").lower()

        for attempt in range(self._resolve_retries):
            try:
                devices = self._device_lister() or {}
            except Exception:
                logger.debug("shadow device listing failed", exc_info=True)
                devices = {}

            if bare in devices:
                return devices[bare]

            if attempt + 1 < self._resolve_retries:
                time.sleep(self._resolve_delay)

        return None

    def _purge_stale_results(self) -> None:
        """进程在创建中途退出(relaunch/崩溃)会留下无人认领的结果文件。"""
        import glob as _glob

        folder = os.path.dirname(self._state_path) or "."
        cutoff = time.time() - 3600.0

        for stale in _glob.glob(os.path.join(folder, "pyas_vss_*.json")):
            try:
                if os.path.getmtime(stale) < cutoff:
                    os.remove(stale)
            except OSError:
                pass

    def _vssadmin_delete(self, shadow_id: str) -> bool:
        try:
            completed = subprocess.run(
                ["vssadmin", "delete", "shadows", f"/shadow={shadow_id}", "/quiet"],
                capture_output=True,
                timeout=120,
                text=True,
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

            if completed.returncode == 0:
                return True
        except Exception:
            logger.debug("vssadmin delete failed", exc_info=True)

        return False

    def _delete_by_id(self, shadow_id: str) -> bool:
        # vssadmin 首选(/quiet 免确认),失败退回 CIM;vssadmin 经
        # delete_hook 注入,否则单元测试会发出真实的删卷影命令
        # (假 ID 打不到真卷影,但会被杀软行为防御当勒索行为记录)
        if self._delete_hook(shadow_id):
            return True

        script = (
            "try{Get-CimInstance Win32_ShadowCopy -Filter \"ID='" + shadow_id + "'\"|"
            "Remove-CimInstance;exit 0}catch{exit 1}"
        )
        ok, _ = self._runner(script, None)
        return ok

    @staticmethod
    def _run_powershell(script: str, result_file: str | None):
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        command = [
            "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                timeout=90,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as error:
            return (False, str(error))

        return (completed.returncode == 0, completed.stdout.decode("utf-8", "ignore"))

    # -- 状态持久化(重启后还能替换/清理自己建的快照) -----------------------

    def _load_state(self):
        try:
            with open(self._state_path, "r", encoding="utf-8") as f:
                stored = json.load(f)

            if isinstance(stored, dict):
                for drive, entry in stored.items():
                    if not isinstance(entry, dict):
                        continue

                    if isinstance(entry.get("history"), list):
                        # v2:重启后 monotonic 基准失效,created 置空 → 回滚
                        # 不可用,但设备仍可被下次 L2 替换/浏览
                        history = [
                            {**item, "created": None}
                            for item in entry["history"]
                            if isinstance(item, dict) and item.get("id") and item.get("device")
                        ]
                        self._snapshots[drive] = {"last_attempt": 0.0, "history": history}
                    elif entry.get("id") and entry.get("device"):
                        # v1 平铺形态 → 迁移为单元素 history
                        self._snapshots[drive] = {
                            "last_attempt": 0.0,
                            "history": [{**entry, "created": None}],
                        }
        except (OSError, ValueError):
            pass

    def verify_snapshots_intact(self):
        """卷影完整性巡检:在册快照被外部删除(vssadmin/WMI/磁盘清理) =
        勒索软件破坏回滚能力的典型前置动作,必须告警。

        返回 None=无法判断(VSS 查询失败/服务未响应,不误报);
        dict(missing=[...], pruned=[...])=有在册 ID 从系统中消失。
        同一 ID 连续 MISS_PRUNE_ROUNDS 轮确认消失后移出台账(pruned):
        首轮已告警,之后多半是 VSS 空间上限正常淘汰最老副本,不消账会
        每 5 分钟重告一次、永不停止。轮数落盘,重启不重置。
        """
        try:
            present = set(self._device_lister().keys())
        except Exception:
            logger.debug("shadow integrity check could not list devices", exc_info=True)
            return None

        missing = []
        pruned = []

        with self._lock:
            for drive, entry in self._snapshots.items():
                kept = []

                for item in entry.get("history", []):
                    shadow_id = item.get("id")

                    if not shadow_id:
                        continue

                    if shadow_id.lower() in present:
                        item["miss_count"] = 0
                        kept.append(item)
                        continue

                    item["miss_count"] = int(item.get("miss_count", 0)) + 1
                    missing.append(f"{drive}:{shadow_id}")

                    if item["miss_count"] >= self._miss_prune_rounds:
                        pruned.append(f"{drive}:{shadow_id}")
                    else:
                        kept.append(item)

                entry["history"] = kept

        if missing or pruned:
            self._save_state()

        if missing:
            logger.warning("managed shadow copies disappeared: %s", ", ".join(missing))

        if pruned:
            logger.info("shadow ledger reconciled: %s", ", ".join(pruned))

        return {"missing": missing, "pruned": pruned}

    def _save_state(self):
        payload = {
            drive: {
                "last_attempt": entry.get("last_attempt", 0.0),
                "history": [
                    {"id": item.get("id"), "device": item.get("device"),
                     "created_wall": item.get("created_wall", 0),
                     "miss_count": item.get("miss_count", 0)}
                    for item in entry.get("history", [])
                ],
            }
            for drive, entry in self._snapshots.items()
        }

        try:
            os.makedirs(os.path.dirname(self._state_path), exist_ok=True)

            with open(self._state_path, "w", encoding="utf-8") as f:
                json.dump(payload, f)
        except OSError:
            logger.debug("vss state save failed", exc_info=True)


# ---------------------------------------------------------------------------
# 宿主集成
# ---------------------------------------------------------------------------


class BehaviorMixin:
    """behavior_defense_switch 的执行体。

    依赖宿主提供:lock_config/pyas_config/write_log/_loc/path_config/
    is_in_whitelist,以及 PYAS_ETW.EtwMixin 在写事件里调用本混入的入口。
    """

    # -- 配置读取(5 秒缓存,热路径不抢 config 锁) ---------------------------

    def _behavior_switch_cached(self) -> bool:
        now = _now()

        if now - getattr(self, "_behavior_switch_stamp", 0.0) > 5.0:
            with self.lock_config:
                self._behavior_switch_value = bool(
                    self.pyas_config.get("behavior_defense_switch", False)
                )
            self._behavior_switch_stamp = now

        return getattr(self, "_behavior_switch_value", False)

    def _behavior_auto_rollback_cached(self) -> bool:
        now = _now()

        if now - getattr(self, "_behavior_auto_stamp", 0.0) > 5.0:
            with self.lock_config:
                self._behavior_auto_value = bool(
                    self.pyas_config.get("behavior_auto_rollback", False)
                )
            self._behavior_auto_stamp = now

        return getattr(self, "_behavior_auto_value", False)

    # -- 写事件入口(EtwMixin._on_etw_write 调用,已在监控后缀闸门之后) ------

    def _spawn_behavior_worker(self, target, name: str) -> None:
        """慢操作(PowerShell 快照/逐文件回滚)的后台派发;测试宿主覆盖为内联。"""
        threading.Thread(target=target, name=name, daemon=True).start()

    def _behavior_on_write(self, pid: int, path: str, now: float | None = None) -> None:
        """写/删事件统一入口:开关关闭直接返回,内部只记文档类目标。

        系统目录、回收站与白名单文件不参与:前者是系统自身高频改写
        (aidd 缓冲等),清空回收站是正常用户操作,白名单是管理员
        明确信任的对象——计入只会制造勒索误报。"""
        if not self._behavior_switch_cached():
            return

        stamp = _now() if now is None else now

        if not BurstHeuristic.is_target(path):
            return

        system_root = str(getattr(self, "path_system", "") or "C:\\Windows")
        path_lower = path.lower()

        if path_lower.startswith(system_root.lower()) or self.is_in_whitelist(path):
            return

        if "$recycle.bin" in path_lower:
            return

        self._behavior_ledger.record(pid, path, stamp)

        escalation = self._behavior_l2.record(pid, path, stamp)

        if escalation:
            self._behavior_escalate(pid, path, stamp)

    def _behavior_escalate(self, pid: int, path: str, stamp: float) -> None:
        """L2:抢在加密蔓延前留存快照;失败只记日志,不影响告警链路。

        PowerShell 建快照可达数十秒,绝不能在 ETW 回调线程里同步执行 ——
        事件消费被堵住会撑爆内核缓冲。派后台线程,冷却由 create_if_due 把关。
        """
        self._ensure_vss_manager()
        drive = path[:2].upper()

        def worker():
            state, device = self._vss.create_if_due(drive)

            if state in ("existing", "cooldown"):
                # 冷却期内复用/上次失败未到期:不重复记日志
                return

            if state == "created":
                self.write_log(
                    "INFO",
                    ACTION_SNAPSHOT,
                    detail=self._loc(BEHAVIOR_LOG_TEXTS["snapshot_created"]).format(drive),
                    pid=pid,
                )
            else:
                self.write_log(
                    "WARN",
                    ACTION_SNAPSHOT,
                    detail=self._loc(BEHAVIOR_LOG_TEXTS["snapshot_failed"]).format(
                        getattr(self._vss, "last_error", "") or "unknown"
                    ),
                    pid=pid,
                    success=False,
                )

        self._spawn_behavior_worker(worker, "PYAS-Behavior-Snapshot")

    def _ensure_vss_manager(self) -> None:
        if getattr(self, "_vss", None) is None:
            data_dir = os.path.join(self.path_config, "PYAS")

            with self.lock_config:
                keep = int(self.pyas_config.get("behavior_snapshot_history", 3) or 3)

            self._vss = VssSnapshotManager(
                state_path=os.path.join(data_dir, "vss_snapshots.json"),
                history_keep=keep,
            )

    def verify_snapshots_intact(self):
        """卷影完整性轮询的宿主入口(ScannerMixin.shadow_integrity_thread 调用)。

        该能力此前只在 VssSnapshotManager 上,宿主没有这个方法,轮询线程
        每轮 AttributeError —— 完整性监控实际从未运行过(2026-10-31 实测)。
        委托给懒创建的管理器:状态文件里存着上个会话在册的卷影,首轮巡检
        也必须能发现它们被外部删除,不能等本会话首次建快照后才武装。
        """
        self._ensure_vss_manager()

        return self._vss.verify_snapshots_intact()

    # -- L3 勒索告警挂钩(EtwMixin._etw_burst_alert 调用) --------------------

    def _behavior_maybe_rollback(self, pid: int) -> None:
        if not self._behavior_switch_cached() or not self._behavior_auto_rollback_cached():
            return

        # 回滚是逐文件 I/O,同样不能堵 ETW 回调线程;台账加锁并发安全
        self._spawn_behavior_worker(
            lambda: self.rollback_process_writes(pid), "PYAS-Behavior-Rollback"
        )

    def rollback_process_writes(self, pid: int, now: float | None = None) -> dict:
        """把该进程在快照之后改写的文件恢复为快照版本,新文件移入隔离目录。"""
        stamp = _now() if now is None else now
        summary = {"restored": 0, "quarantined": 0, "skipped": 0, "failed": 0}

        drives = self._snapshot_drives()

        if not drives:
            self.write_log(
                "WARN",
                ACTION_ROLLBACK,
                detail=self._loc(BEHAVIOR_LOG_TEXTS["rollback_no_snapshot"]),
                pid=pid,
                success=False,
            )
            return summary

        for drive, device, created in drives:
            if created is None:
                continue  # 重启加载的旧快照:没有可靠的时间基准,不回滚

            paths = self._behavior_ledger.files_since(pid, created, drive, stamp)

            for path in paths:
                self._rollback_one(path, device, drive, summary)

        self.write_log(
            "WARN",
            ACTION_ROLLBACK,
            detail=self._loc(BEHAVIOR_LOG_TEXTS["rollback_summary"]).format(
                summary["restored"], summary["quarantined"], summary["skipped"], summary["failed"]
            ),
            pid=pid,
            success=summary["failed"] == 0,
        )
        self._behavior_ledger.forget(pid)
        return summary

    def _snapshot_drives(self):
        self._ensure_vss_manager()
        return self._vss.drives()

    def _rollback_one(self, path: str, device: str, drive: str, summary: dict) -> None:
        # 白名单文件绝不回滚:管理员明确信任的对象不因启发式而改写
        try:
            if self.is_in_whitelist(path):
                summary["skipped"] += 1
                return
        except Exception:
            logger.debug("whitelist check failed for %s", path, exc_info=True)

        source = VssSnapshotManager.snapshot_path(device, path)

        try:
            if os.path.isfile(source):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                shutil.copy2(source, path)
                summary["restored"] += 1
            elif os.path.isfile(path):
                # 快照里没有 = 该进程新建的文件,移入隔离目录而不是删除
                staging = os.path.join(
                    self.path_config, "PYAS", ROLLBACK_STAGING_DIRNAME, str(int(time.time()))
                )
                os.makedirs(staging, exist_ok=True)
                destination = os.path.join(staging, os.path.basename(path))
                counter = 1

                while os.path.exists(destination):
                    stem, ext = os.path.splitext(os.path.basename(path))
                    destination = os.path.join(staging, f"{stem}_{counter}{ext}")
                    counter += 1

                shutil.move(path, destination)
                summary["quarantined"] += 1
            else:
                summary["skipped"] += 1
        except OSError as error:
            summary["failed"] += 1
            logger.warning("rollback failed for %s: %s", path, error)
