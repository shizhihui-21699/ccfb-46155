package maternity.pairing.legacy

import scala.util.Random

/**
 * 旧版配对码生成器 —— 保留在这里 ONLY 用于:
 *   1. 回归测试:证明新系统能识别它产出的弱码;
 *   2. 作为审计对照,说明缺陷模式。
 *
 * 缺陷模式(本项目审计发现共 3 处同类写法):
 *   Char 与 Int 用 `+` 混算时,Scala/Java 把结果提升为 Int,
 *   拼进字符串的是这个整数的十进制文本,而不是一个字符。
 *
 *   '0' + 7  ==  55 (Int)  -> 拼出 "55",而不是 "7"
 *
 * 于是每个"随机位"实际变成固定的两位十进制数(48..57),
 * 码面看起来 16 位,真正的随机信息只有 8 个十进制位(10^8),
 * 且结构固定(每两位落在 48~57),攻击者极易枚举。
 *
 * 禁止在新代码中使用。新实现见 maternity.pairing.PairingCode。
 */
object LegacyPairingCode {

  /** 缺陷点 1:母婴腕带配对码 —— '0' 与随机整数相加。 */
  def generatePairingCode(rand: Random): String = {
    val sb = new StringBuilder
    var i = 0
    while (i < 8) {
      // BUG: Char + Int => Int(48..57),拼进去的是 "48".."57"
      sb.append('0' + rand.nextInt(10))
      i += 1
    }
    sb.toString
  }

  /** 缺陷点 2:护士站临时授权码 —— 'A' 与随机整数相加,同样的提升问题。 */
  def generateStaffAuthCode(rand: Random): String = {
    val sb = new StringBuilder
    var i = 0
    while (i < 6) {
      // BUG: Char + Int => Int(65..90),拼进去的是 "65".."90"
      sb.append('A' + rand.nextInt(26))
      i += 1
    }
    sb.toString
  }

  /** 缺陷点 3:校验位 —— 求和后想取数字字符,又犯了同样的错。 */
  def checksumDigit(payload: String): String = {
    val sum = payload.foldLeft(0)((acc, c) => acc + c.toInt)
    // BUG: Char + Int => Int,返回的是 "48".."57" 而不是 "0".."9"
    ('0' + (sum % 10)).toString
  }
}
