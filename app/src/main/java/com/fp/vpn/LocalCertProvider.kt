package com.fp.vpn

import android.util.Base64
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.security.KeyStore

// 证书仅供 MITM 解密 TLS 用；明文协议(默认)不需要、也不要装 CA(ACE/易盾会查用户 CA 列表)。
// ca(dir)：首次调用生成一把本地 CA 并持久化到 dir/fpvpn_ca.{crt,key}，之后复用同一把(保证“App 签发的叶子”与“用户装的 CA”同源)。
object LocalCertProvider {
  @Volatile private var cert: X509Certificate? = null
  @Volatile private var key: PrivateKey? = null

  init { if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) Security.addProvider(BouncyCastleProvider()) }

  @JvmStatic @Synchronized
  fun ca(dir: File): Pair<X509Certificate, PrivateKey> {
    if (cert == null || key == null) { if (!load(dir)) { gen(); persist(dir) } }
    return cert!! to key!!
  }

  @Synchronized fun reset(dir: File) {
    File(dir, "fpvpn_ca.crt").delete(); File(dir, "fpvpn_ca.key").delete()
    cert = null; key = null
  }

  private fun gen() {
    val kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048, SecureRandom())
    val kp = kpg.generateKeyPair()
    val now = System.currentTimeMillis()
    val sub = X500Name("CN=FpVpn Local CA, O=FpVpn, C=CN")
    val b = JcaX509v3CertificateBuilder(sub, BigInteger(now.toString()), Date(now - 86400000L), Date(now + 3650L * 86400000L), sub, kp.public)
    cert = JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private)))
    key = kp.private
  }

  private fun persist(dir: File) {
    try {
      File(dir, "fpvpn_ca.crt").writeText(pemEncode("CERTIFICATE", cert!!.encoded))
      File(dir, "fpvpn_ca.key").writeText(Base64.encodeToString(key!!.encoded, Base64.NO_WRAP))
    } catch (_: Exception) {}
  }

  private fun load(dir: File): Boolean = try {
    val cf = File(dir, "fpvpn_ca.crt"); val kf = File(dir, "fpvpn_ca.key")
    if (!cf.exists() || !kf.exists()) false else {
      cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(pemDecode(cf.readText()))) as X509Certificate
      key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(Base64.decode(kf.readText(), Base64.NO_WRAP)))
      true
    }
  } catch (e: Exception) { false }

  fun caDer(dir: File): ByteArray = ca(dir).first.encoded

  fun issueLeaf(ca: X509Certificate, capk: PrivateKey, cn: String, sans: List<String>): Triple<X509Certificate, PrivateKey, Array<X509Certificate>> {
    val kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048, SecureRandom())
    val kp = kpg.generateKeyPair()
    val now = System.currentTimeMillis()
    val serial = BigInteger(now.toString())
    val b = JcaX509v3CertificateBuilder(
      X500Name(ca.subjectX500Principal.name), serial, Date(now - 86400000L), Date(now + 365L * 86400000L),
      X500Name("CN=" + cn), kp.public)
    if (sans.isNotEmpty()) {
      val names = GeneralNames(sans.map { GeneralName(GeneralName.dNSName, it) }.toTypedArray())
      b.addExtension(Extension.subjectAlternativeName, false, names)
    }
    val holder: X509CertificateHolder = b.build(JcaContentSignerBuilder("SHA256withRSA").build(capk))
    val leaf = JcaX509CertificateConverter().getCertificate(holder)
    return Triple(leaf, kp.private, arrayOf(leaf, ca))
  }

  fun buildServerKeyStore(chain: Array<X509Certificate>, key: PrivateKey): KeyStore {
    val ks = KeyStore.getInstance("PKCS12"); ks.load(null, null)
    ks.setKeyEntry("leaf", key, CharArray(0), chain)
    return ks
  }

  @JvmStatic
  fun exportPkcs12(): ByteArray {
    val (ca, capk) = ca(File("/tmp"))
    val (leaf, key, chain) = issueLeaf(ca, capk, "com.fp.vpn", listOf("com.fp.vpn"))
    val ks = buildServerKeyStore(chain, key)
    val bos = java.io.ByteArrayOutputStream()
    ks.store(bos, CharArray(0))
    return bos.toByteArray()
  }

  private fun pemEncode(type: String, der: ByteArray): String {
    val b = Base64.encodeToString(der, Base64.NO_WRAP)
    return "-----BEGIN " + type + "-----\n" + b + "\n-----END " + type + "-----\n"
  }
  private fun pemDecode(pem: String): ByteArray {
    val s = pem.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").replace("\n", "").replace("\r", "")
    return Base64.decode(s, Base64.NO_WRAP)
  }
}
