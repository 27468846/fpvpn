package com.fp.vpn

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import java.io.File
import kotlin.concurrent.thread

class MainActivity : Activity() {
  private lateinit var tvStatus: TextView
  private lateinit var tvLog: TextView
  private lateinit var etApp: EditText
  private lateinit var tvApps: TextView
  private val logBuf = StringBuilder()
  private val REQ_VPN = 100
  private val REQ_DOC = 101

  override fun onCreate(s: Bundle?) {
    super.onCreate(s)
    setContentView(R.layout.activity_main)
    tvStatus = findViewById(R.id.tvStatus)
    tvLog = findViewById(R.id.tvLog)
    etApp = findViewById(R.id.etApp)
    tvApps = findViewById(R.id.tvApps)
    findViewById<Button>(R.id.btnStart).setOnClickListener {
      val prep = VpnService.prepare(this)
      if (prep != null) startActivityForResult(prep, REQ_VPN) else startVpn()
    }
    findViewById<Button>(R.id.btnStop).setOnClickListener {
      startService(Intent(this, PacketVpnService::class.java).setAction(PacketVpnService.ACTION_STOP))
      tvStatus.text = "状态: 已请求停止"
    }
    findViewById<Button>(R.id.btnImport).setOnClickListener { pickFp() }
    findViewById<Button>(R.id.btnDir).setOnClickListener { toggleDown() }
    findViewById<Button>(R.id.btnCert).setOnClickListener { installCa() }
    findViewById<Button>(R.id.btnSaveApp).setOnClickListener { saveApp() }
    findViewById<Button>(R.id.btnGlobalApp).setOnClickListener { globalApp() }
    refreshApps()
    refreshDir()
    thread(name = "ui-log", isDaemon = true) {
      var shown = 0
      while (true) {
        val list = PacketVpnService.uiLogs
        synchronized(list) {
          while (shown < list.size) {
            val line = list[shown]
            runOnUiThread { tvLog.append(line + "\n") }
            shown++
          }
        }
        Thread.sleep(600)
      }
    }
  }

  // 下行改写开关：文件 filesDir/apply_down 内容 "1" 为开，服务启动时读取
  private fun downEnabled(): Boolean = File(filesDir, "apply_down").readTextOrNull()?.trim() == "1"

  private fun File.readTextOrNull(): String? = try { if (exists()) readText() else null } catch (e: Exception) { null }

  private fun toggleDown() {
    try {
      val f = File(filesDir, "apply_down")
      if (downEnabled()) { f.writeText("0"); log("下行改写已关闭(重启VPN生效)") }
      else { f.writeText("1"); log("下行改写已开启(重启VPN生效)") }
      refreshDir()
    } catch (e: Exception) { log("切换失败: " + e.message) }
  }

  private fun refreshDir() {
    val b = findViewById<Button>(R.id.btnDir)
    b.text = if (downEnabled()) "下行改写: 开 (上行+下行都改)" else "下行改写: 关 (只改上行)"
  }

  private fun saveApp() {
    val pkg = etApp.text.toString().trim()
    if (pkg.isEmpty()) { log("包名为空"); return }
    if (pkg in PacketVpnService.GAME_DENY) {
      log("已拒绝 " + pkg + ": " + PacketVpnService.GAME_DENY_REASON)
      tvStatus.text = "状态: 已拒绝(游戏黑名单)"
      return
    }
    try {
      val f = File(filesDir, "allowed_pkgs")
      val cur = if (f.exists()) f.readText().lines().map { it.trim() }.filter { it.isNotEmpty() }.toMutableSet() else mutableSetOf()
      if (!cur.add(pkg)) { log("已存在: " + pkg); refreshApps(); return }
      f.writeText(cur.joinToString("\n") + "\n")
      etApp.setText("")
      log("已添加指定应用 " + pkg + "（重启VPN生效）")
      tvStatus.text = "状态: 已设指定应用(重启VPN生效)"
      refreshApps()
    } catch (e: Exception) { log("保存失败: " + e.message) }
  }

  private fun globalApp() {
    try {
      val f = File(filesDir, "allowed_pkgs")
      if (f.exists()) f.delete()
      log("已恢复全局(所有应用走VPN，重启生效)")
      tvStatus.text = "状态: 全局模式(重启VPN生效)"
      refreshApps()
    } catch (e: Exception) { log("失败: " + e.message) }
  }

  private fun refreshApps() {
    val f = File(filesDir, "allowed_pkgs")
    val list = if (f.exists()) f.readText().lines().map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
    tvApps.text = if (list.isEmpty()) "当前: 全局(所有应用)" else "当前指定: " + list.joinToString(", ")
  }

  private fun pickFp() {
    val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply { addCategory(Intent.CATEGORY_OPENABLE); type = "*/*" }
    try { startActivityForResult(i, REQ_DOC) } catch (e: Exception) { log("唤起文件选择失败: " + e.message) }
  }

  private fun importFp(uri: Uri) {
    try {
      val out = File(filesDir, "rules.fp")
      contentResolver.openInputStream(uri)?.use { inp -> out.outputStream().use { o -> inp.copyTo(o) } }
      tvStatus.text = "状态: 已导入规则(重启VPN生效)"
      log("已导入 -> rules.fp (" + out.length() + "B)，重启VPN生效")
    } catch (e: Exception) { log("导入失败: " + e.message) }
  }

  private fun installCa() {
    try {
      val p12 = LocalCertProvider.exportPkcs12()
      val it = android.security.KeyChain.createInstallIntent()
      it.putExtra(android.security.KeyChain.EXTRA_NAME, "FpVpn 凭据")
      it.putExtra(android.security.KeyChain.EXTRA_PKCS12, p12)
      startActivity(it)
      log("已唤起安装凭据(PKCS12,密码为空)。仅TLS-MITM需要;明文场景忽略")
    } catch (e: Exception) { log("安装凭据失败: " + e.message) }
  }

  override fun onActivityResult(req: Int, res: Int, data: Intent?) {
    super.onActivityResult(req, res, data)
    if (req == REQ_VPN) {
      if (res == Activity.RESULT_OK) startVpn() else tvStatus.text = "状态: VPN 授权被拒绝/取消"
    } else if (req == REQ_DOC && res == Activity.RESULT_OK) {
      data?.data?.let { importFp(it) }
    }
  }

  private fun startVpn() {
    startService(Intent(this, PacketVpnService::class.java))
    tvStatus.text = "状态: 启动中"
  }

  fun log(msg: String) {
    logBuf.append(msg).append('\n')
    runOnUiThread { tvLog.text = logBuf.toString() }
  }
}