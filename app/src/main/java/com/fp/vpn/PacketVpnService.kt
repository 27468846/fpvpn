package com.fp.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.app.usage.UsageStatsManager
import android.util.Log
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

// 本地透明代理 VPN v2：TUN(三层IP) -> 自研数据面(完整TCP握手/重排/窗口/重传+FIN/RST) -> TCP 明文流跑 FpRules。
// v1 病根（实测）：TcpFlow 构造期对未 connect 的 Socket 取 getOutputStream() -> SocketException，
// 每个 SYN 直接崩一次；且 connect()(8s 超时)跑在唯一的 tun 读线程里，全局串行。v2 全部拆到每流独立线程，
// tun 读线程只做解析与分发，永不做阻塞 IO。
class PacketVpnService : VpnService() {
  companion object {
    const val TAG = "FpVpn"
    const val ACTION_STOP = "com.fp.vpn.STOP"
    const val FIN = 0x01; const val SYN = 0x02; const val RST = 0x04; const val PSH = 0x08; const val ACK = 0x10
    const val MSS = 1400
    const val MTU = 1500
    const val USE_NATIVE = false
    const val TXQ_CAP = 4096
    const val MAX_FLOWS = 512
    const val CONNECT_TIMEOUT = 15000
    const val IDLE_TIMEOUT = 300000L
    const val UDP_TIMEOUT = 120000L
    const val STAT_INTERVAL = 60000L
    // GAME_DENY 去除：王者荣耀 com.tencent.tmgp.sgame（及 sgamehd/zh）放行，走本 VPN 隧道。
    val GAME_DENY = setOf<String>()
    const val GAME_DENY_REASON = "游戏黑名单已移除，游戏一律放行走 VPN"
    private val EMPTY = ByteArray(0)
    // 界面可见日志（无 adb 时截图排查用）
    val uiLogs: MutableList<String> = java.util.Collections.synchronizedList(java.util.ArrayList())
    fun logUi(msg: String) {
      uiLogs.add(msg)
      if (uiLogs.size > 400) uiLogs.removeAt(0)
    }
  }

  private fun slog(m: String) { Log.i(TAG, m); logUi(m) }
  private fun elog(m: String, e: Exception) { Log.e(TAG, m, e); logUi("$m: ${e.message}") }

  @Volatile var running = false
  private var pfd: ParcelFileDescriptor? = null
  private var tunIn: FileInputStream? = null
  private var tunOut: FileOutputStream? = null
  private var rules: List<FpRules.Rule> = FpRules.default()
  private var rulePorts: Set<Int> = emptySet()
  @Volatile private var applyUp = true
  @Volatile private var applyDown = false
  private val tcp = ConcurrentHashMap<Long, TcpFlow>()
  private val udp = ConcurrentHashMap<Long, UdpFlow>()
  private val txQ = LinkedBlockingQueue<ByteArray>(TXQ_CAP)
  private val bytesUp = AtomicLong(0)
  private val bytesDown = AtomicLong(0)
  private val dropped = AtomicInteger(0)
  private var statT = 0L

  private fun gameForeground(): Boolean {
    try {
      val usm = getSystemService(UsageStatsManager::class.java) ?: return false
      val now = System.currentTimeMillis()
      val st = usm.queryUsageStats(UsageStatsManager.INTERVAL_BEST, now - 5000, now) ?: return false
      val top = st.maxByOrNull { it.lastTimeUsed } ?: return false
      return top.packageName in GAME_DENY
    } catch (_: Exception) { return false }
  }

  override fun onStartCommand(intent: Intent?, f: Int, s: Int): Int {
    if (intent?.action == ACTION_STOP) { stopAll(); return START_NOT_STICKY }
    startForegroundNotification()
    val rf = File(filesDir, "rules.fp")
    rules = if (rf.exists()) FpRules.fromFile(rf).ifEmpty { FpRules.default() } else FpRules.default()
    val pf = File(filesDir, "rule_ports")
    rulePorts = if (pf.exists())
      pf.readText().split(',', ' ', '\n').mapNotNull { it.trim().toIntOrNull() }.toSet() else emptySet()
    val df = File(filesDir, "apply_down")
    applyDown = try { df.exists() && df.readText().trim() == "1" } catch (_: Exception) { false }
    slog("rules loaded=" + rules.size + " active=" + rules.count { it.active } + " rulePorts=" + rulePorts + " applyUp=$applyUp applyDown=$applyDown")
    val dns = systemDns()
    slog("vpn dns=" + dns.joinToString(","))
    val b = Builder()
      .addAddress("10.19.88.1", 24)
      .addRoute("0.0.0.0", 0)
      .setMtu(MTU)
      .setSession("FpVpn")
    dns.forEach { d -> try { b.addDnsServer(d) } catch (_: Exception) {} }
    // 传输面硬隔离：addAllowedApplication / addDisallowedApplication 互斥，二选一分支。
    if (gameForeground()) { Log.i(TAG, "game foreground but GAME_DENY 已空 -> 放行走 VPN") }
    var allowList: List<String> = emptyList()
    val f = File(filesDir, "allowed_pkgs")
    if (f.exists()) {
      val raw = f.readText().lines().map { it.trim() }.filter { it.isNotEmpty() }
      allowList = raw.filterNot { GAME_DENY.contains(it) }
      if (allowList.size != raw.size) {
        try { f.writeText(allowList.joinToString("\n") + "\n") } catch (_: Exception) {}
        Log.w(TAG, GAME_DENY_REASON + " removed=" + (raw - allowList.toSet()))
      }
    }
    if (allowList.isNotEmpty()) {
      allowList.forEach { pkg -> try { b.addAllowedApplication(pkg) } catch (_: Exception) {} }
    } else {
      GAME_DENY.forEach { pkg -> try { b.addDisallowedApplication(pkg) } catch (_: Exception) {} }
    }
    val p = b.establish() ?: run { stopAll(); return START_NOT_STICKY }
    pfd = p
    tunIn = FileInputStream(p.fileDescriptor)
    tunOut = FileOutputStream(p.fileDescriptor)
    running = true
    txQ.clear()
    dropped.set(0)
    thread(name = "tun-tx", isDaemon = true) { txLoop() }
    thread(name = "tun-read", isDaemon = true) { readLoop() }
    thread(name = "reaper", isDaemon = true) { reaperLoop() }
    Log.i(TAG, "vpn established mtu=" + MTU)
    return START_STICKY
  }

  // 底层网络（非 tun/NPT）的 DNS 拿过来当 VPN DNS；硬编码 8.8.8.8 在国内普遍解析失败/被劫持。
  private fun systemDns(): List<String> {
    val out = ArrayList<String>()
    try {
      val cm = getSystemService(ConnectivityManager::class.java) ?: return fallbackDns()
      cm.allNetworksOrEmpty().forEach { n ->
        try {
          val lp = cm.getLinkProperties(n) ?: return@forEach
          val iname = lp.interfaceName ?: ""
          if (iname.startsWith("tun") || iname.startsWith("npt")) return@forEach
          lp.dnsServers?.forEach { s ->
            val h = s.hostAddress?.substringAfterLast('/')?.trim()
            if (!h.isNullOrEmpty() && h != "0.0.0.0" && h !in out) out.add(h)
          }
        } catch (_: Exception) {}
      }
    } catch (_: Exception) {}
    if (out.isEmpty()) return fallbackDns()
    return out.take(4)
  }

  private fun fallbackDns(): List<String> = listOf("223.5.5.5", "119.29.29.29", "114.114.114.114")

  private fun ConnectivityManager.allNetworksOrEmpty(): Array<android.net.Network> =
    try { allNetworks ?: emptyArray() } catch (_: Exception) { emptyArray() }

  override fun onRevoke() { stopAll(); super.onRevoke() }

  private fun startForegroundNotification() {
    val nm = getSystemService(NotificationManager::class.java)
    if (android.os.Build.VERSION.SDK_INT >= 26)
      nm.createNotificationChannel(NotificationChannel("fpvpn", "FpVpn", NotificationManager.IMPORTANCE_LOW))
    val nb = if (android.os.Build.VERSION.SDK_INT >= 26)
      Notification.Builder(this, "fpvpn") else Notification.Builder(this)
    startForeground(1, nb.setSmallIcon(android.R.drawable.stat_notify_sync).setContentTitle("FpVpn")
      .setContentText("本地封包改写运行中").setOngoing(true).build())
  }

  private fun stopAll() {
    running = false
    tcp.values.forEach { it.kill() }; tcp.clear()
    udp.values.forEach { it.kill() }; udp.clear()
    try { pfd?.close() } catch (_: Exception) {}
    stopForeground(true); stopSelf()
  }

  // 唯一写 tun 的线程：任何其它地方禁止直接碰 tunOut，全部经 txQ 串行化
  private fun txLoop() {
    while (running) {
      val pkt = try { txQ.poll(500, TimeUnit.MILLISECONDS) } catch (_: InterruptedException) { continue }
      if (pkt == null) continue
      try { tunOut?.write(pkt, 0, pkt.size) } catch (e: Exception) { dropped.addAndGet(1); Log.e(TAG, "tx write fail", e) }
    }
  }

  private fun reaperLoop() {
    while (running) {
      try { Thread.sleep(5000) } catch (_: Exception) { return }
      val now = System.currentTimeMillis()
      val it = udp.entries.iterator()
      while (it.hasNext()) { val e = it.next(); if (now - e.value.lastActive > UDP_TIMEOUT) { e.value.kill(); it.remove() } }
      tcp.values.forEach { it.idleCheck(now) }
      if (now - statT > STAT_INTERVAL) {
        statT = now
        val act = rules.filter { it.hits.get() > 0 }.joinToString(", ") { it.name + "=" + it.hits.get() }
        Log.i(TAG, "stat tcp=" + tcp.size + " udp=" + udp.size + " up=" + bytesUp.get() + " down=" + bytesDown.get()
          + " drop=" + dropped.get() + (if (act.isEmpty()) "" else " ruleHits[" + act + "]"))
      }
    }
  }

  private fun readLoop() {
    val buf = ByteArray(32768)
    while (running) {
      val n = try { tunIn!!.read(buf) } catch (e: Exception) { if (running) Log.e(TAG, "tun read", e); -1 }
      if (n <= 0) { if (!running) break; continue }
      if (n < 20) continue
      val pkt = buf.copyOf(n)
      try { onIpPacket(pkt) } catch (e: Exception) { Log.e(TAG, "pkt", e) }
    }
  }

  private fun onIpPacket(b: ByteArray) {
    val vih = b[0].toInt() and 0xFF
    if ((vih ushr 4) != 4) return
    val ihl = (vih and 0x0F) * 4
    if (ihl < 20) return
    val proto = b[9].toInt() and 0xFF
    val total = ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
    if (total < ihl || total > b.size) return
    val src = b.copyOfRange(12, 16); val dst = b.copyOfRange(16, 20)
    when (proto) { 6 -> onTcp(src, dst, b, ihl, total); 17 -> onUdp(src, dst, b, ihl, total) }
  }

  private fun ipToLong(ip: ByteArray): Long =
    ((ip[0].toLong() and 0xFF) shl 24) or ((ip[1].toLong() and 0xFF) shl 16) or
      ((ip[2].toLong() and 0xFF) shl 8) or (ip[3].toLong() and 0xFF)

  private fun ip4(b: ByteArray): String = b.joinToString(".") { (it.toInt() and 0xFF).toString() }

  private fun flowKey(src: ByteArray, sp: Int, dst: ByteArray, dp: Int): Long {
    var h = ipToLong(src); h = h * 31 + sp; h = h * 31 + ipToLong(dst); h = h * 31 + dp
    return h
  }

  // TCP 序号运算（32 位回绕安全）：rel(a,b)=0 表示相等，>0 表示 a 在 b 之后
  private fun rel(a: Long, b: Long): Long {
    val d = (a - b) and 0xFFFFFFFFL
    return if (d >= 0x80000000L) d - 0x100000000L else d
  }

  private fun onTcp(src: ByteArray, dst: ByteArray, b: ByteArray, ihl: Int, total: Int) {
    val o = ihl
    if (total < o + 20) return
    val sp = u16(b, o); val dp = u16(b, o + 2)
    val seq = u32(b, o + 4); val ack = u32(b, o + 8)
    val doff = ((b[o + 12].toInt() and 0xFF) ushr 4) * 4
    if (doff < 20 || o + doff > total) return
    val flags = b[o + 13].toInt() and 0xFF
    val win = u16(b, o + 14)
    val payload = if (total > o + doff) b.copyOfRange(o + doff, total) else EMPTY
    val key = flowKey(src, sp, dst, dp)
    if ((flags and RST) != 0) { tcp.remove(key)?.kill(); return }
    val isSyn = (flags and SYN) != 0 && (flags and ACK) == 0
    val cur = tcp[key]
    if (isSyn) {
      // 客户端重传 SYN 时，上游可能正在连：只要流还活着就直接忽略本次 SYN，别把它拆了重连
      if (cur != null && !cur.handshakeDone) return
      cur?.kill()
      val fl = TcpFlow(src, sp, dst, dp, seq, win.toLong())
      slog("SYN ${ip4(src)}:$sp -> ${ip4(dst)}:$dp")
      if (tcp.size >= MAX_FLOWS) { fl.kill(); Log.w(TAG, "too many flows, drop syn"); return }
      tcp[key] = fl
      fl.start()
      return
    }
    val fl = tcp[key] ?: return
    fl.onClientSegment(seq, ack, flags, win.toLong(), payload)
  }

  private fun nextIsn(): Long {
    val v = System.nanoTime() and 0xFFFFFFFFL
    return if (v < 1024) v + 4096 else v
  }

  // 所有 tun 出包统一入口：非阻塞投递，满则短暂重试后丢弃并计数（绝不在 tun 读线程里阻塞）
  fun txEnqueue(p: ByteArray) {
    var n = 0
    while (n < 3) {
      if (txQ.offer(p)) return
      dropped.addAndGet(1); n++
      try { Thread.sleep(20) } catch (_: Exception) { return }
    }
  }

  // ---------- TCP 流 ----------
  inner class TcpFlow(
    val cip: ByteArray, val cport: Int, val sip: ByteArray, val sport: Int,
    private val clientIsn: Long, private var cWnd: Long
  ) {
    val key = flowKey(cip, cport, sip, sport)
    val isn = nextIsn()
    private val lock = Object()
    private val cq = LinkedBlockingQueue<ByteArray>()      // 客户端乱序段(未重组前的有序数据)
    private val pend = HashMap<Long, ByteArray>()          // 乱序重排缓冲 seq->data
    private val unacked = ArrayList<Pair<Long, ByteArray>>() // 已发未确认段 base->data
    private var cSeq = clientIsn + 1
    private var sUna = isn + 1
    private var sNxt = isn + 1
    private var cFin = false
    private var sFin = false
    private var closed = false
    private var lastActive = System.currentTimeMillis()
    private var upBytes = 0L
    private var downBytes = 0L
    private var reason = "open"
    private var mssOpt = ByteArray(4).also { it[0] = 0x02; it[1] = 0x04; put16(it, 2, MSS) }
    private val upStream = FpRules.RuleStream(rules)
    private val downStream = FpRules.RuleStream(rules)
    private val sock = Socket()
    @Volatile var handshakeDone = false
    @Volatile private var downFirst = true

    private fun gated(): Boolean = rulePorts.isEmpty() || rulePorts.contains(sport) || rulePorts.contains(cport)

    fun start() {
      thread(name = "tcp-conn", isDaemon = true) { connectUp() }
    }

    private fun connectUp() {
      try { protect(sock) } catch (_: Exception) {}
      try {
        sock.tcpNoDelay = true
        sock.keepAlive = false
        sock.connect(InetSocketAddress(InetAddress.getByAddress(sip), sport), CONNECT_TIMEOUT)
      } catch (e: Exception) {
        reason = "connect-fail"
        elog("connect ${ip4(sip)}:$sport", e)
        sendRst(); kill(); return
      }
      slog("dial ok ${ip4(sip)}:$sport")
      synchronized(lock) { lastActive = System.currentTimeMillis() }
      sendSynAck()
      thread(name = "tcp-c2s", isDaemon = true) { upLoop() }
      thread(name = "tcp-s2c", isDaemon = true) { downLoop() }
    }

    private fun upLoop() {
      try {
        val sout = sock.getOutputStream()
        while (!closed) {
          val d = cq.poll(500, TimeUnit.MILLISECONDS) ?: continue
          if (d.isEmpty()) break
          sout.write(d); sout.flush()
          upBytes += d.size
        }
      } catch (e: Exception) { reason = "up-err"; Log.e(TAG, "up", e) }
      finally { try { sock.shutdownOutput() } catch (_: Exception) {} }
    }

    private fun downLoop() {
      try {
        val sin = sock.getInputStream()
        val buf = ByteArray(16384)
        while (!closed) {
          val n = try { sin.read(buf) } catch (_: Exception) { break }
          if (n < 0) break
          var d = buf.copyOf(n)
          if (applyDown && gated()) d = downStream.apply(d, true)
          downBytes += d.size
          if (downFirst) { downFirst = false; slog("down first ${d.size}B from ${ip4(sip)}:$sport") }
          onUpData(d)
        }
      } catch (e: Exception) { Log.e(TAG, "down", e) }
      finally { onUpEof() }
    }

    fun sendSynAck() {
      handshakeDone = true
      txEnqueue(buildTcp(sip, sport, cip, cport, isn, clientIsn + 1, SYN or ACK, EMPTY, mssOpt, 0xFFFF))
    }

    fun onClientSegment(seq: Long, ack: Long, flags: Int, win: Long, payload: ByteArray) {
      synchronized(lock) {
        lastActive = System.currentTimeMillis()
        cWnd = win
        if ((flags and ACK) != 0) handleAck(ack)
      }
      var consumed = false
      if (payload.isNotEmpty()) {
        val r = rel(seq, cSeq)
        if (r == 0L) {
          var d = payload
          if (applyUp && gated()) d = upStream.apply(d, true)
          bytesUp.addAndGet(d.size.toLong())
          if (!cq.offer(d, 500, TimeUnit.MILLISECONDS)) { reason = "up-backpressure"; kill(); return }
          cSeq += d.size
          consumed = true
          drainPend()
        } else if (r > 0) {
          synchronized(lock) { pend[seq] = payload }
        }
      }
      if ((flags and FIN) != 0) {
        synchronized(lock) {
          if (payload.isEmpty()) drainPend()
          cFin = true
        }
        // 发哨兵让 upLoop 收尾：flush 已完成的重组数据后 shutdownOutput
        cq.offer(EMPTY)
      }
      val needAck = consumed || (flags and FIN) != 0
      if (needAck) sendAck()
      if (cFin) maybeDone()
    }


    private var dupAck = 0
    private var upSent = clientIsn + 1L   // 已交给上游 socket 的客户端序号（用于"是否还有未决数据"）

    private fun drainPend() {
      var moved = true
      while (moved) {
        moved = false
        val it = pend.entries.iterator()
        while (it.hasNext()) {
          val e = it.next()
          if (rel(e.key, cSeq) <= 0) {
            var d = e.value
            if (rel(e.key, cSeq) < 0) {
              val cut = rel(cSeq, e.key).toInt()
              if (cut >= d.size) { it.remove(); continue }
              d = d.copyOfRange(cut, d.size)
            }
            if (applyUp && gated()) d = upStream.apply(d, true)
            bytesUp.addAndGet(d.size.toLong())
            cq.offer(d, 500, TimeUnit.MILLISECONDS)
            cSeq += d.size
            it.remove(); moved = true
          }
        }
      }
      upSent = cSeq
    }

    private fun handleAck(ack: Long) {
      if (rel(ack, sUna) > 0) {
        sUna = ack
        dupAck = 0
        val it = unacked.iterator()
        while (it.hasNext()) {
          val e = it.next()
          if (rel(ack, e.first) >= e.second.size.toLong()) it.remove() else break
        }
        lock.notifyAll()
      } else if (rel(ack, sUna) == 0L) {
        dupAck++
        if (dupAck >= 3 && unacked.isNotEmpty()) { // 三次重复 ACK：快重传最旧未确认段
          dupAck = 0
          val e = unacked[0]
          txEnqueue(buildTcp(sip, sport, cip, cport, e.first, cSeq, PSH or ACK, e.second, null, cWnd.toInt()))
        }
      }
    }

    // server->client：按客户端窗口分片发送，保留未确认段以便快重传
    private fun onUpData(d: ByteArray) {
      var i = 0
      while (i < d.size && !closed) {
        var chunk: ByteArray? = null
        synchronized(lock) {
          var waited = 0L
          while (!closed) {
            val out = sNxt - sUna
            val win = if (cWnd < 1024) 1024L else cWnd
            if (out < win) {
              val take = minOf(MSS.toLong(), d.size.toLong() - i, win - out).toInt()
              chunk = d.copyOfRange(i, i + take)
              unacked.add(Pair(sNxt, chunk!!))
              sNxt += take
              i += take
              lastActive = System.currentTimeMillis()
              break
            }
            if (waited > 8000) { // 零窗口拖太久，探一针
              val probe = byteArrayOf(0)
              txEnqueue(buildTcp(sip, sport, cip, cport, sNxt, cSeq, PSH or ACK, probe, null, cWnd.toInt()))
              waited = 0
            }
            lock.wait(500); waited += 500
          }
        }
        val c = chunk ?: return
        txEnqueue(buildTcp(sip, sport, cip, cport, sNxt - c.size, cSeq, PSH or ACK, c, null, cWnd.toInt()))
      }
    }

    private fun onUpEof() {
      synchronized(lock) {
        if (sFin) { lock.notifyAll(); return }
        sFin = true
        sendFinLocked()
        lock.notifyAll()
      }
      maybeDone()
    }

    private fun sendAck() {
      synchronized(lock) {
        txEnqueue(buildTcp(sip, sport, cip, cport, sNxt, cSeq, ACK, EMPTY, null, cWnd.toInt()))
      }
    }

    private fun sendFinLocked() {
      txEnqueue(buildTcp(sip, sport, cip, cport, sNxt, cSeq, FIN or ACK, EMPTY, null, cWnd.toInt()))
      sNxt += 1
      sUna = sNxt
    }

    private fun sendRst() {
      try { txQ.offer(buildTcp(sip, sport, cip, cport, sNxt, cSeq, RST or ACK, EMPTY, null, cWnd.toInt()), 200, TimeUnit.MILLISECONDS) }
      catch (_: Exception) {}
    }

    private fun maybeDone() {
      if (closed) return
      if (cFin && sFin) {
        thread(name = "tcp-linger", isDaemon = true) {
          try { Thread.sleep(1500) } catch (_: Exception) {}
          reason = if (reason == "open") "done" else reason
          kill()
        }
      } else if (cFin && !sFin) {
        // 客户端已关，等 server EOF；server 若一直不发数据由 idleCheck 兜底
      } else if (sFin && !cFin) {
        // server 已关，等客户端 ACK 我们的 FIN；已有段会触发 ACK
      }
    }

    fun idleCheck(now: Long) {
      if (closed) return
      if (now - lastActive > IDLE_TIMEOUT) { reason = "idle"; kill() }
    }

    fun kill() {
      synchronized(lock) {
        if (closed) return
        closed = true
        lock.notifyAll()
      }
      try { sock.close() } catch (_: Exception) {}
      tcp.remove(key)
      Log.i(TAG, "conn " + ip4(cip) + ":" + cport + " -> " + ip4(sip) + ":" + sport + " up=" + upBytes + " down=" + downBytes
        + " ruleUp=" + upStreamRef() + " close=" + reason)
    }

    private fun upStreamRef(): String = rules.filter { it.hits.get() > 0 }.joinToString(",") { it.name + "=" + it.hits.get() }

    fun buildTcp(
      si: ByteArray, sp: Int, di: ByteArray, dp: Int, seq: Long, ack: Long,
      flags: Int, payload: ByteArray, options: ByteArray?, window: Int
    ): ByteArray {
      val opt = options ?: EMPTY
      val tcpLen = 20 + opt.size + payload.size
      val ip = ByteArray(20 + tcpLen)
      ip[0] = 0x45.toByte(); ip[1] = 0
      put16(ip, 2, 20 + tcpLen); put16(ip, 4, 0); ip[6] = 0; ip[7] = 0
      ip[8] = 64; ip[9] = 6; put16(ip, 10, 0)
      System.arraycopy(si, 0, ip, 12, 4); System.arraycopy(di, 0, ip, 16, 4)
      put16(ip, 10, checksum(ip, 0, 20))
      val o = 20
      put16(ip, o, sp); put16(ip, o + 2, dp)
      put32(ip, o + 4, seq); put32(ip, o + 8, ack)
      val doff = (20 + opt.size) / 4
      ip[o + 12] = ((doff shl 4) or 0).toByte(); ip[o + 13] = flags.toByte()
      put16(ip, o + 14, if (window in 0..0xFFFF) window else 0xFFFF)
      put16(ip, o + 16, 0); put16(ip, o + 18, 0)
      if (opt.isNotEmpty()) System.arraycopy(opt, 0, ip, o + 20, opt.size)
      if (payload.isNotEmpty()) System.arraycopy(payload, 0, ip, o + 20 + opt.size, payload.size)
      val ph = ByteArray(12)
      System.arraycopy(si, 0, ph, 0, 4); System.arraycopy(di, 0, ph, 4, 4)
      ph[8] = 0; ph[9] = 6; put16(ph, 10, tcpLen)
      var sum = onesum(ph, 0, 12) + onesum(ip, o, tcpLen)
      while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
      put16(ip, o + 16, sum.inv() and 0xFFFF)
      return ip
    }
  }

  // ---------- UDP 流 ----------
  inner class UdpFlow(val cip: ByteArray, val cport: Int, val sip: ByteArray, val sport: Int) {
    val key = flowKey(cip, cport, sip, sport)
    val ds = DatagramSocket()
    @Volatile var lastActive = System.currentTimeMillis()
    @Volatile var firstReply = true
    private var closed = false

    init {
      try { protect(ds) } catch (_: Exception) {}
      thread(name = "udp-rx", isDaemon = true) {
        val rb = ByteArray(2048)
        try {
          while (running && !closed) {
            val rp = DatagramPacket(rb, rb.size)
            ds.receive(rp)
            var out = rp.data.copyOf(rp.length)
            if (applyDown && (rulePorts.isEmpty() || rulePorts.contains(sport))) out = FpRules.apply(out, rules)
            bytesDown.addAndGet(out.size.toLong())
            lastActive = System.currentTimeMillis()
            if (firstReply) { firstReply = false; slog("UDP reply ${out.size}B from ${ip4(sip)}:$sport") }
            txEnqueue(buildUdp(sip, sport, cip, cport, out))
          }
        } catch (_: Exception) {}
      }
    }

    fun send(d: ByteArray) {
      try {
        ds.send(DatagramPacket(d, d.size, InetAddress.getByAddress(sip), sport))
        lastActive = System.currentTimeMillis()
      } catch (_: Exception) {}
    }

    fun kill() { closed = true; try { ds.close() } catch (_: Exception) {} }
  }

  private fun onUdp(src: ByteArray, dst: ByteArray, b: ByteArray, ihl: Int, total: Int) {
    val o = ihl
    if (total < o + 8) return
    val sp = u16(b, o); val dp = u16(b, o + 2)
    val ulen = u16(b, o + 4)
    if (ulen < 8 || o + ulen > total) return
    val payload = b.copyOfRange(o + 8, o + ulen)
    val key = flowKey(src, sp, dst, dp)
    var fl = udp[key]
    if (fl == null) {
      fl = UdpFlow(src, sp, dst, dp)
      udp[key] = fl
      fl.lastActive = System.currentTimeMillis()
      slog("UDP flow ${ip4(src)}:$sp -> ${ip4(dst)}:$dp")
    }
    var data = payload
    if (applyUp && (rulePorts.isEmpty() || rulePorts.contains(dp))) data = FpRules.apply(data, rules)
    bytesUp.addAndGet(data.size.toLong())
    fl.send(data)
  }

  fun buildUdp(si: ByteArray, sp: Int, di: ByteArray, dp: Int, payload: ByteArray): ByteArray {
    val udpLen = 8 + payload.size
    val ip = ByteArray(20 + udpLen)
    ip[0] = 0x45.toByte(); ip[1] = 0
    put16(ip, 2, 20 + udpLen); put16(ip, 4, 0); ip[6] = 0; ip[7] = 0
    ip[8] = 64; ip[9] = 17; put16(ip, 10, 0)
    System.arraycopy(si, 0, ip, 12, 4); System.arraycopy(di, 0, ip, 16, 4)
    put16(ip, 10, checksum(ip, 0, 20))
    val o = 20
    put16(ip, o, sp); put16(ip, o + 2, dp); put16(ip, o + 4, udpLen); put16(ip, o + 6, 0)
    System.arraycopy(payload, 0, ip, o + 8, payload.size)
    var sum = 0
    if (dp != 0 || sp != 0) {
      val ph = ByteArray(12)
      System.arraycopy(si, 0, ph, 0, 4); System.arraycopy(di, 0, ph, 4, 4)
      ph[8] = 0; ph[9] = 17; put16(ph, 10, udpLen)
      sum = (onesum(ph, 0, 12) + onesum(ip, o, udpLen))
      while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    }
    put16(ip, o + 6, if (sum == 0) 0 else (sum.inv() and 0xFFFF))
    return ip
  }

  private fun onesum(b: ByteArray, off: Int, len: Int): Int {
    var sum = 0L; var i = off
    while (i + 1 < off + len) { sum += u16(b, i).toLong(); i += 2 }
    if (i < off + len) sum += ((b[i].toInt() and 0xFF) shl 8).toLong()
    while ((sum ushr 16) != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
    return sum.toInt()
  }
  private fun checksum(b: ByteArray, off: Int, len: Int): Int = onesum(b, off, len).inv() and 0xFFFF

  private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
  private fun u32(b: ByteArray, o: Int): Long =
    ((b[o].toLong() and 0xFF) shl 24) or ((b[o + 1].toLong() and 0xFF) shl 16) or
      ((b[o + 2].toLong() and 0xFF) shl 8) or (b[o + 3].toLong() and 0xFF)
  private fun put16(b: ByteArray, o: Int, v: Int) {
    b[o] = ((v shr 8) and 0xFF).toByte(); b[o + 1] = (v and 0xFF).toByte()
  }
  private fun put32(b: ByteArray, o: Int, v: Long) {
    b[o] = ((v shr 24) and 0xFF).toByte(); b[o + 1] = ((v shr 16) and 0xFF).toByte()
    b[o + 2] = ((v shr 8) and 0xFF).toByte(); b[o + 3] = (v and 0xFF).toByte()
  }
}