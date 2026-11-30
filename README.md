# 新生儿防盗腕带配对系统

产科母婴腕带配对码的生成与核对(Scala 2.13)。

## 模块

| 文件 | 职责 |
|------|------|
| `PairingCode.scala` | 新配对码生成:8 位 × 32 无歧义字符集,SecureRandom,格式校验 |
| `WeakCodeDetector.scala` | 识别旧版缺陷实现产出的弱码(结构指纹匹配) |
| `PairingService.scala` | 发放 / 扫码核对 / 弱码拦截与重配 / 失败锁定;核对 O(1) |
| `legacy/LegacyPairingCode.scala` | 旧版缺陷实现,仅作回归对照,禁止使用 |

缺陷根因与排查方法见 [AUDIT.md](AUDIT.md)。

## 测试

```bash
JAVA_HOME=/opt/homebrew/opt/openjdk sbt test
```
