本版本修复两类规则层误报:文档型 HTML 与压缩分发产物不再命中能力型下载器规则。

- 修复 Gradle 8.2.1 官方单文件用户手册(userguide_single.html)被 TrojanDownloader_Linux_Stager 命中弹窗:文档 HTML 头部的标准标签现作为能力型 stager/PS 规则的排除依据 —— 手册与指南里的命令示例不再成片误报;真实 POSIX/PS 载体脚本检测语义不变,HTML/HTA 载荷类威胁由专属规则负责不受影响
- 新增回归用例四向锁死:文档 HTML 不命中/真实 stager 语义照常检出/HTML 凭据窃取检测不波及/排除作用域不漂移

