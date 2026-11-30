package maternity.pairing

import java.security.SecureRandom
import scala.util.Random

class PairingCodeSpec extends munit.FunSuite {

  private val rand = new SecureRandom()

  test("生成的码:长度 8,全部字符在字符集内") {
    (1 to 10000).foreach { _ =>
      val code = PairingCode.generate(rand)
      assertEquals(code.length, PairingCode.CodeLength)
      assert(PairingCode.isWellFormed(code), s"非法码: $code")
    }
  }

  test("生成的码:无固定前缀,每位都随机") {
    val codes = (1 to 20000).map(_ => PairingCode.generate(rand))
    // 每一位上,不同取值应接近字符集大小(32),旧实现第 1 位恒为 '4'/'5'
    (0 until PairingCode.CodeLength).foreach { pos =>
      val distinct = codes.map(_(pos)).distinct.size
      assert(distinct > 20, s"第 $pos 位只有 $distinct 种取值,疑似退化")
    }
  }

  test("生成的码:大规模不重复(2^40 空间下 10 万个码不应相撞)") {
    val codes = (1 to 100000).map(_ => PairingCode.generate(rand)).distinct
    assertEquals(codes.size, 100000)
  }

  test("归一化:去空白、转大写") {
    assertEquals(PairingCode.normalize("  ab23cd  "), "AB23CD")
    assertEquals(PairingCode.normalize(null), "")
  }

  test("格式校验拒绝:长度错、字符集外字符(0/O/1/I/L)") {
    assert(!PairingCode.isWellFormed("ABC"))
    assert(!PairingCode.isWellFormed("0B23CDEFG")) // 含 0
    assert(!PairingCode.isWellFormed("OB23CDEFG")) // 含 O
    assert(!PairingCode.isWellFormed("1B23CDEFG")) // 含 1
    assert(!PairingCode.isWellFormed(null))
  }
}

class WeakCodeDetectorSpec extends munit.FunSuite {

  test("旧版配对码(缺陷点 1)全部识别为弱码") {
    val rand = new Random(42)
    (1 to 5000).foreach { _ =>
      val legacyCode = legacy.LegacyPairingCode.generatePairingCode(rand)
      assertEquals(
        WeakCodeDetector.detect(legacyCode),
        Some(WeakCodeDetector.LegacyPairingCode),
        s"漏检: $legacyCode"
      )
    }
  }

  test("旧版授权码(缺陷点 2)全部识别为弱码") {
    val rand = new Random(42)
    (1 to 5000).foreach { _ =>
      val legacyCode = legacy.LegacyPairingCode.generateStaffAuthCode(rand)
      assertEquals(
        WeakCodeDetector.detect(legacyCode),
        Some(WeakCodeDetector.LegacyStaffAuthCode),
        s"漏检: $legacyCode"
      )
    }
  }

  test("旧版校验位(缺陷点 3)产出落在 48..57 的整数字符串") {
    // 证明缺陷模式存在:返回值是两位数字而非一个字符
    val r = legacy.LegacyPairingCode.checksumDigit("anything")
    assert(r.length == 2, s"校验位应是 1 个字符,实际: $r")
    val n = r.toInt
    assert(n >= 48 && n <= 57)
  }

  test("新版码不误报为弱码") {
    val rand = new SecureRandom()
    (1 to 10000).foreach { _ =>
      assert(!WeakCodeDetector.isWeak(PairingCode.generate(rand)))
    }
  }

  test("旧版配对码结构:16 位、每两位 ∈ [48,57] —— 记录缺陷指纹") {
    val legacyCode = legacy.LegacyPairingCode.generatePairingCode(new Random(7))
    assertEquals(legacyCode.length, 16)
    legacyCode.grouped(2).foreach { pair =>
      val n = pair.toInt
      assert(n >= 48 && n <= 57, s"异常段: $pair")
    }
  }
}

class PairingServiceSpec extends munit.FunSuite {

  private val now = 1_700_000_000L

  test("发放并核对:正向通过") {
    val svc = new PairingService()
    val p = svc.issue("M001", "B001", now)
    assertEquals(svc.verify(p.code, "M001", "B001"), Matched)
  }

  test("核对:码错、腕带错都不通过") {
    val svc = new PairingService()
    val p = svc.issue("M001", "B001", now)
    assertEquals(svc.verify("XXXXXXXX", "M001", "B001"), NoMatch)
    assertEquals(svc.verify(p.code, "M002", "B001"), NoMatch)
    assertEquals(svc.verify(p.code, "M001", "B002"), NoMatch)
  }

  test("弱码治理:登记的旧弱码核对时被拦截并要求重配") {
    val svc = new PairingService()
    val weakCode = legacy.LegacyPairingCode.generatePairingCode(new Random(1))
    svc.registerLegacy(Pairing(weakCode, "M100", "B100", now, weak = true))
    assertEquals(svc.verify(weakCode, "M100", "B100"), WeakCodeRejected)

    // 重配后:旧码失效,新码可用
    val fresh = svc.rePair("M100", "B100", now + 1)
    assert(!WeakCodeDetector.isWeak(fresh.code))
    assertEquals(svc.verify(weakCode, "M100", "B100"), WeakCodeRejected) // 旧码仍是弱码,不放行
    assertEquals(svc.verify(fresh.code, "M100", "B100"), Matched)
  }

  test("弱码治理:批量扫描并修复全部存量弱码") {
    val svc = new PairingService()
    val rand = new Random(9)
    // 3 个弱码 + 2 个新码
    (1 to 3).foreach { i =>
      val wc = legacy.LegacyPairingCode.generatePairingCode(rand)
      svc.registerLegacy(Pairing(wc, s"M$i", s"B$i", now, weak = true))
    }
    svc.issue("M8", "B8", now)
    svc.issue("M9", "B9", now)

    assertEquals(svc.findWeakPairings().size, 3)
    val repaired = svc.repairAllWeak(now + 1)
    assertEquals(repaired.size, 3)
    assert(repaired.forall(p => PairingCode.isWellFormed(p.code)))
    assertEquals(svc.findWeakPairings().size, 0)
    repaired.foreach(p => assertEquals(svc.verify(p.code, p.motherBandId, p.babyBandId), Matched))
  }

  test("防枚举:同一腕带连续失败 5 次后锁定") {
    val svc = new PairingService()
    svc.issue("M001", "B001", now)
    (1 to 5).foreach(_ => svc.verify("ZZZZZZZZ", "M001", "B001"))
    assertEquals(svc.verify("ZZZZZZZZ", "M001", "B001"), Locked)
  }

  test("性能:20 万次核对在 5 秒内完成(热路径 O(1))") {
    val svc = new PairingService()
    val pairings = (1 to 1000).map(i => svc.issue(s"M$i", s"B$i", now))
    val start = System.nanoTime()
    var hits = 0
    (1 to 200000).foreach { i =>
      val p = pairings(i % pairings.size)
      if (svc.verify(p.code, p.motherBandId, p.babyBandId) == Matched) hits += 1
    }
    val elapsedMs = (System.nanoTime() - start) / 1000000
    assertEquals(hits, 200000)
    assert(elapsedMs < 5000, s"核对过慢: ${elapsedMs}ms")
  }
}
