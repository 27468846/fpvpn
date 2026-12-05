package com.fp.vpn

import android.util.Log
import java.io.File
import java.util.Random
import java.util.concurrent.atomic.AtomicInteger

// .fp 滤镜规则：与 tools/fp_engine.py 语义一致。
// Search "序|字节,..."  锚点命中；序号基准不统一(有0有1)，按各自 min 归一到 0-based 相对锚点偏移。
// Modify "序|字节"      把锚点后该相对偏移处的字节替换为给定值（等长替换，不改长度）。
// Modify "序|RND"       每个命中点写随机字节（0..255），替代固定值（如固定 00），避免服务端侧按固定模式识别。
//                       仅在报文为明文且该字节无帧内校验约束时有效；密文/TLS/带CRC帧下任何改写都会破坏整帧。
//
// v2 变化：
// 1) RuleStream：按连接维护 carry 缓冲（上一片末尾 seqLen-1 字节），Search 跨 TCP 段不再漏匹配；
//    已被修改过的字节不会二次修改（只允许改落在本片新数据区的字节）。
// 2) 每条 Rule 自带 hits 计数器，供日志/统计判“到底改没改到”。
// 3) looksLikeTls()：TLS 记录头启发式，命中即整片跳过，杜绝明文规则误伤密文连接。
class FpRules {
  data class Rule(val name: String, val seq: ByteArray, val modifyOff: Int, val modifyVal: Int) {
    val randomize: Boolean get() = modifyVal < 0
    val active: Boolean get() = seq.isNotEmpty() && modifyOff >= 0
    val hits: AtomicInteger = AtomicInteger(0)
  }

  companion object {
    const val TAG = "FpVpn"
    // 内置默认规则 = 当前这份 .fp 中真正生效的 3 条（另 3 条 Modify 为空 / 2 条 Head 空规则均无效，按原文件语义忽略）
    private const val DEFAULT_XML =
      "<FilterList>\n" +
        "<Filter><Name>滤镜4</Name><Mode>Advanced</Mode><Search>1|01,2|0A,3|00,4|23</Search><Modify>12|00</Modify></Filter>\n" +
        "<Filter><Name>滤镜5</Name><Mode>Advanced</Mode><Search>0|01,1|0A,2|00,3|1D</Search><Modify>11|00</Modify></Filter>\n" +
        "<Filter><Name>滤镜5-副本</Name><Mode>Advanced</Mode><Search>0|01,1|0A,2|00,3|09</Search><Modify>11|00</Modify></Filter>\n" +
        "</FilterList>\n"

    private val rnd = Random()
    private val EMPTY = ByteArray(0)

    fun default(): List<Rule> = parse(DEFAULT_XML)

    fun fromFile(f: File): List<Rule> =
      try { parse(f.readText()) } catch (e: Exception) { Log.e(TAG, "fp parse fail", e); emptyList() }

    fun parse(xml: String): List<Rule> {
      val out = ArrayList<Rule>()
      val blocks = xml.split("<Filter>")
      for (i in 1 until blocks.size) {
        val block = blocks[i].substringBefore("</Filter>")
        val name = tag(block, "Name")
        val search = pairs(tag(block, "Search"))
        val modify = pairs(tag(block, "Modify"))
        if (search.isEmpty() || modify.isEmpty()) continue
        val base = search.keys.minOrNull() ?: 0
        val maxk = search.keys.maxOrNull() ?: 0
        val seq = ByteArray(maxk - base + 1)
        for ((k, v) in search) seq[k - base] = v.toByte()
        val mk = modify.keys.minOrNull() ?: 0
        val mv = modify.values.firstOrNull() ?: 0
        out.add(Rule(name.trim(), seq, mk - base, mv))
      }
      return out
    }

    fun apply(data: ByteArray, rules: List<Rule>): ByteArray = applyCount(data, rules).first

    fun applyCount(data: ByteArray, rules: List<Rule>): Pair<ByteArray, Int> {
      val b = data.copyOf()
      var hits = 0
      for (r in rules) {
        if (!r.active) continue
        var i = indexOf(b, r.seq, 0)
        while (i >= 0) {
          val pos = i + r.modifyOff
          if (pos in b.indices) {
            b[pos] = if (r.randomize) rnd.nextInt(256).toByte() else r.modifyVal.toByte()
            r.hits.incrementAndGet(); hits++
          }
          i = indexOf(b, r.seq, i + 1)
        }
      }
      return Pair(b, hits)
    }

    fun looksLikeTls(d: ByteArray): Boolean {
      if (d.size < 3) return false
      val b0 = d[0].toInt() and 0xFF
      val b1 = d[1].toInt() and 0xFF
      val b2 = d[2].toInt() and 0xFF
      return b0 in 0x14..0x17 && b1 == 0x03 && b2 in 0x00..0x04
    }

    private fun indexOf(h: ByteArray, n: ByteArray, from: Int): Int {
      if (n.isEmpty() || h.size - from < n.size) return -1
      outer@ for (i in from..h.size - n.size) {
        for (j in n.indices) if (h[i + j] != n[j]) continue@outer
        return i
      }
      return -1
    }

    private fun tag(block: String, name: String): String {
      val a = block.indexOf("<$name>"); if (a < 0) return ""
      val b = block.indexOf("</$name>", a); if (b < 0) return ""
      return block.substring(a + name.length + 2, b).replace("\r", "").trim()
    }

    private fun pairs(s: String): Map<Int, Int> {
      val m = HashMap<Int, Int>()
      if (s.isEmpty()) return m
      for (p in s.split(",")) {
        p.trim()
        if ('|' in p) {
          val kv = p.split("|", limit = 2)
          val key = kv[0].trim().toInt()
          val tok = kv[1].trim().uppercase()
          m[key] = if (tok == "RND") -1 else tok.toInt(16)
        }
      }
      return m
    }
  }

  // 每条 TCP 流一个实例：streamCtx(方向) 各自维护 carry，uStream 与 dStream 不共用缓冲。
  class RuleStream(private val rules: List<Rule>) {
    private var carry: ByteArray = EMPTY
    private val maxLen: Int = rules.filter { it.active }.maxOfOrNull { it.seq.size } ?: 0

    // 返回本片改写后的字节（等长）；guard=true 时跳过 TLS 记录片
    fun apply(chunk: ByteArray, guard: Boolean): ByteArray {
      if (chunk.isEmpty()) return chunk
      if (rules.isEmpty() || maxLen <= 0) { carry = EMPTY; return chunk }
      if (guard && looksLikeTls(chunk)) { carry = tail(chunk, maxLen - 1); return chunk }
      val keep = if (maxLen > 1) maxLen - 1 else 0
      if (keep == 0) {
        val (out, _) = applyCount(chunk, rules)
        return out
      }
      val cl = carry.size
      val work = if (cl == 0) chunk else carry + chunk
      val b = work.copyOf()
      var hits = 0
      for (r in rules) {
        if (!r.active) continue
        var i = indexOf(b, r.seq, 0)
        while (i >= 0) {
          val pos = i + r.modifyOff
          // 只改落在“本片新数据区”的字节：carry 区里的字节上一片已经发出去，改它没有意义还会重复计数
          if (pos in b.indices && pos >= cl) {
            b[pos] = if (r.randomize) rnd.nextInt(256).toByte() else r.modifyVal.toByte()
            r.hits.incrementAndGet(); hits++
          }
          i = indexOf(b, r.seq, i + 1)
        }
      }
      carry = tail(b, keep)
      return b.copyOfRange(cl, b.size)
    }

    private fun tail(b: ByteArray, n: Int): ByteArray =
      if (n <= 0 || b.size <= n) EMPTY else b.copyOfRange(b.size - n, b.size)
  }
}