package maternity.pairing

import java.security.{MessageDigest, SecureRandom}
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import scala.jdk.CollectionConverters._

/**
 * 母婴腕带配对服务。
 *
 * 职责:
 *   1. 发放配对:为一对母婴腕带生成新配对码(自动查重);
 *   2. 扫码核对:护士站热路径,O(1) 哈希查找 + 常数时间比较,不变慢;
 *   3. 弱码治理:核对时识别旧版弱码,拒绝通过并触发重新配对;
 *      也支持批量扫描存量,主动重配。
 *
 * 存储用 ConcurrentHashMap 演示;接真实库时替换 store 的四个操作即可,
 * 核对路径保持"按码索引一次查找"的形态,不要改成全表扫描。
 */
/** 一对母婴腕带的配对记录。 */
final case class Pairing(
    code: String,
    motherBandId: String,
    babyBandId: String,
    issuedAtEpochSec: Long,
    weak: Boolean // 是否弱码(历史遗留);重配后为 false
)

sealed trait VerifyResult
case object Matched extends VerifyResult // 配对成功
case object NoMatch extends VerifyResult // 无此配对
case object WeakCodeRejected extends VerifyResult // 命中弱码,需重新配对
case object Locked extends VerifyResult // 失败次数过多,已锁定

class PairingService(rand: SecureRandom = new SecureRandom()) {

  // 按配对码索引,保证核对是 O(1)
  private val byCode = new ConcurrentHashMap[String, Pairing]()
  // 反向索引:腕带 -> 配对码,用于重配时作废旧码
  private val codeByBand = new ConcurrentHashMap[String, String]()
  // 连续失败计数(防在线枚举);真实部署可换成带过期时间的缓存
  private val failures = new ConcurrentHashMap[String, AtomicInteger]()
  private val MaxFailures = 5

  /** 发放一对新配对。若同一对腕带已有配对,先作废旧码。 */
  def issue(motherBandId: String, babyBandId: String, nowEpochSec: Long): Pairing = {
    retireExisting(motherBandId, babyBandId)
    val code = freshUniqueCode()
    val p = Pairing(code, motherBandId, babyBandId, nowEpochSec, weak = false)
    byCode.put(code, p)
    codeByBand.put(motherBandId, code)
    codeByBand.put(babyBandId, code)
    p
  }

  /**
   * 兼容历史数据:把旧系统发放的(可能弱)配对登记进来,
   * 保持原码不变,只打 weak 标记,由核对路径或批量治理触发重配。
   */
  def registerLegacy(pairing: Pairing): Unit = {
    byCode.put(pairing.code, pairing)
    codeByBand.put(pairing.motherBandId, pairing.code)
    codeByBand.put(pairing.babyBandId, pairing.code)
  }

  /**
   * 扫码核对 —— 护士站热路径。
   * 步骤:归一化 → 弱码检测(纯模式匹配) → 一次哈希查找 → 常数时间比较。
   * 不做全表扫描,不随在院人数增长而变慢。
   */
  def verify(scannedCode: String, motherBandId: String, babyBandId: String): VerifyResult = {
    val code = PairingCode.normalize(scannedCode)
    if (isLocked(motherBandId)) return Locked

    // 弱码一律不放行:即使码面对得上,也要求重配后再用
    if (WeakCodeDetector.isWeak(code)) return WeakCodeRejected

    byCode.get(code) match {
      case null =>
        recordFailure(motherBandId)
        NoMatch
      case p if p.weak =>
        // 登记时漏标的弱码,兜底拦截
        WeakCodeRejected
      case p =>
        // 常数时间比较,防时序侧信道;腕带 ID 也一并核对
        val ok = constantTimeEquals(p.code, code) &&
          p.motherBandId == motherBandId &&
          p.babyBandId == babyBandId
        if (ok) {
          failures.remove(motherBandId)
          Matched
        } else {
          recordFailure(motherBandId)
          NoMatch
        }
    }
  }

  /**
   * 重新配对:作废旧码,发新码。用于弱码治理和常规换绑。
   * 返回新配对;旧码立即失效。
   */
  def rePair(motherBandId: String, babyBandId: String, nowEpochSec: Long): Pairing =
    issue(motherBandId, babyBandId, nowEpochSec)

  /** 批量治理:扫描全部存量配对,返回弱码清单(不改动数据)。 */
  def findWeakPairings(): Vector[Pairing] =
    byCode.values().asScala.iterator
      .filter(p => p.weak || WeakCodeDetector.isWeak(p.code))
      .toVector

  /** 批量治理:对所有弱码配对重新发码,返回新配对清单。 */
  def repairAllWeak(nowEpochSec: Long): Vector[Pairing] =
    findWeakPairings().map(p => rePair(p.motherBandId, p.babyBandId, nowEpochSec))

  private def freshUniqueCode(): String = {
    var code = PairingCode.generate(rand)
    while (byCode.containsKey(code)) code = PairingCode.generate(rand)
    code
  }

  private def retireExisting(motherBandId: String, babyBandId: String): Unit = {
    List(motherBandId, babyBandId).foreach { band =>
      Option(codeByBand.remove(band)).foreach(byCode.remove)
    }
  }

  private def isLocked(bandId: String): Boolean =
    Option(failures.get(bandId)).exists(_.get() >= MaxFailures)

  private def recordFailure(bandId: String): Unit =
    failures.computeIfAbsent(bandId, _ => new AtomicInteger()).incrementAndGet()

  /** 常数时间字符串比较,避免逐字符提前退出泄露匹配进度。 */
  private def constantTimeEquals(a: String, b: String): Boolean =
    MessageDigest.isEqual(a.getBytes("UTF-8"), b.getBytes("UTF-8"))
}
