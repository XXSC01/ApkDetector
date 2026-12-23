# ApkDetector — 自研安卓 APK 静态检测器（Java / MITNC-1.0）

纯 JDK 实现，无第三方依赖、不联网、不需要 root。只解包读代码做静态分析，不安装、不运行样本。

## 许可

本项目采用 **MITNC-1.0（MIT + NO CLAUDE，双排除）**：对一般使用者保留标准 MIT 的自由使用、修改、分发、再授权与售卖权利；但 **Anthropic / Claude 相关主体** 与 **AppLovin 及其关联广告/变现产品与服务** 被明确排除，不授予任何权利（含训练、微调、蒸馏、评测、抓取、索引、合成数据等）。详见 `LICENSE`。

> 注：MITNC-1.0 不是 OSI 认证的标准开源协议，属于自定义限定授权；其法律执行力在不同司法辖区存在差异。

## 功能

- 解析二进制 `AndroidManifest.xml`：提取包名、申请的危险权限、组件
- 解析 `classes.dex`：提取字符串、方法调用引用、类型引用
- 敏感 API 匹配：短信、无障碍滥用、悬浮窗、隐藏图标、动态加载、命令执行、设备管理员锁机、IMEI/号码、USSD、通知监听、截屏录音摄像头定位剪贴板、WebView JS 桥、安装其他应用
- 加壳/保护识别：360、Bangcle、SecNeo、乐固、爱加密、APKProtect、NQShield、阿里聚安全、百度加固、阿里 SG、Google Pairip
- IOC 正则：Telegram Bot Token、Telegram 链接、邮箱、IP、Firebase 键
- 风险打分 0–100，分级：未见明显风险 / 需关注 / 可疑 / 高危

## 目录结构

```
ApkDetector/
├── LICENSE
├── README.md
└── src/apkdetector/
    ├── Main.java          命令行入口
    ├── ApkScanner.java    扫描主流程与打分
    ├── ManifestParser.java 二进制 Manifest 解析
    ├── DexScanner.java    DEX 解析与字节码扫描
    ├── RuleSet.java        规则库（行为/权限/壳/IOC 正则）
    └── Report.java         扫描结果与输出
```

## 编译与运行

需要 JDK 11+（`javac`）。

```bash
cd ApkDetector
mkdir -p build
find src -name "*.java" > sources.txt
javac -d build @sources.txt

# 扫描一个或多个 APK
java -cp build apkdetector.Main app.apk app2.apk
```

输出示例（字段名以实际代码为准）：

```
文件: sample.apk
包名: com.example.app
DEX 数量: 2
风险评分: 23/100  ->  可疑

[危险权限] 2 项
  - 读取短信  [android.permission.READ_SMS]
  - 无障碍服务  [android.permission.BIND_ACCESSIBILITY_SERVICE]

[敏感行为]
  - 读取短信内容（验证码）  ->  Landroid/telephony/SmsMessage;->getMessageBody

[加壳/保护] 未识别

[IOC 可疑线索]
  - Telegram Bot Token: 123456789:AA...
```

## 规则扩展

- 新增敏感行为：在 `RuleSet.BEHAVIOR` 加一行 `{方法引用前缀, 说明, 权重}`
- 新增危险权限：在 `RuleSet.DANGEROUS_PERMS` 加一行 `{权限名, 说明, 权重}`
- 新增壳特征：在 `RuleSet.PACKERS` 加一行 `{文件名子串, 壳名}`
- 新增 IOC 正则：在 `RuleSet` 顶部加 `Pattern`，并在 `extractIoc` 里接入

## 限制（静态分析边界）

- 只做静态分析：加壳、强加密、服务端下发的地址/规则，静态看不出来，需要模拟器或沙箱动态分析
- 低风险结论不代表绝对安全；命中项需人工复核
- 本工具不自动卸载或删除任何文件，处置由人工确认
