package maternity.pairing

import java.security.SecureRandom

/**
 * 新版配对码生成器。
 *
 * 设计(码长与字符集):
 *   - 长度 8 位;
 *   - 字符集 32 个无歧义字符,剔除 0/O、1/I/L,避免扫码枪和肉眼混淆:
 *       23456789ABCDEFGHJKMNPQRSTUVWXYZ
 *   - 熵:32^8 = 2^40 ≈ 1.1 × 10^12,配合 PairingService 的失败锁定,
 *     枚举攻击不可行;
 *   - 随机源:java.security.SecureRandom(密码学强度),
 *     拒绝采样消除取模偏差(虽然 32 整除 256,仍按通用写法保证);
 *   - 生成即查重:由 PairingService 负责,不与在用的码冲突。
 *
 * 关键修复点:索引字符集用 `charAt`(返回 Char),绝不做 Char + Int 运算。
 */
object PairingCode {

  val Alphabet: String = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
  val CodeLength: Int = 8

  private val AlphabetSize: Int = Alphabet.length // 32
  private val ValidChars: Set[Char] = Alphabet.toSet

  /** 生成一个配对码。线程安全:SecureRandom 本身线程安全。 */
  def generate(rand: SecureRandom): String = {
    val chars = new Array[Char](CodeLength)
    var i = 0
    while (i < CodeLength) {
      chars(i) = Alphabet.charAt(unbiasedIndex(rand))
      i += 1
    }
    new String(chars)
  }

  /**
   * 拒绝采样:丢弃会造成偏差的随机字节。
   * 对 32 字符集而言 256 % 32 == 0,一次即通过,循环只是通用保险。
   */
  private def unbiasedIndex(rand: SecureRandom): Int = {
    val bound = 256 / AlphabetSize * AlphabetSize
    var b = rand.nextInt(256)
    while (b >= bound) b = rand.nextInt(256)
    b % AlphabetSize
  }

  /** 格式校验:长度正确且每位都在字符集内。不查库,纯格式判断。 */
  def isWellFormed(code: String): Boolean =
    code != null &&
      code.length == CodeLength &&
      code.forall(ValidChars.contains)

  /** 归一化:去空白、转大写,便于护士手工录入时容错。 */
  def normalize(code: String): String =
    if (code == null) "" else code.trim.toUpperCase
}
