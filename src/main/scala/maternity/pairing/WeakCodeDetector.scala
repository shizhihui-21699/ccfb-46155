package maternity.pairing

/**
 * 弱码识别:判断一个已发放的码是否属于旧版缺陷实现产出的码。
 *
 * 旧版缺陷(Char + Int 提升为 Int 后拼接)会留下结构指纹:
 *   - 配对码:8 段,每段是 '0'+n 的整数值 48..57  → 16 位纯数字,每两位 ∈ [48,57]
 *   - 授权码:6 段,每段是 'A'+n 的整数值 65..90  → 12 位纯数字,每两位 ∈ [65,90]
 *
 * 已发放腕带在核对时先过这个检测,命中即触发重新配对(见 PairingService)。
 */
object WeakCodeDetector {

  sealed trait WeakKind
  case object LegacyPairingCode extends WeakKind // 母婴配对码弱码
  case object LegacyStaffAuthCode extends WeakKind // 护士站授权码弱码

  private val LegacyPairingPattern = "^(?:4[0-9]|5[0-7]){8}$".r
  private val LegacyAuthPattern = "^(?:6[5-9]|[78][0-9]|90){6}$".r

  /**
   * 返回 Some(kind) 表示是弱码及弱码类型;None 表示不是已知弱码结构。
   * 注意:这是纯模式匹配,O(码长),不触碰存储,可放在核对热路径上。
   */
  def detect(code: String): Option[WeakKind] = {
    if (code == null) None
    else if (LegacyPairingPattern.matches(code)) Some(LegacyPairingCode)
    else if (LegacyAuthPattern.matches(code)) Some(LegacyStaffAuthCode)
    else None
  }

  def isWeak(code: String): Boolean = detect(code).isDefined
}
