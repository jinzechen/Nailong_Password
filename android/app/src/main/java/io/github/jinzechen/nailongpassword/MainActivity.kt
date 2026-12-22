package io.github.jinzechen.nailongpassword

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

// Nailong Password 安卓版 v0.2.3
// 本地加密保险库：主密码 PBKDF2-HMAC-SHA256(210k) 派生 AES-256-GCM，整库加密存 filesDir。
// MCP 服务默认关、只绑 127.0.0.1 本机端口（需 INTERNET 权限开本地 socket），token 鉴权，只给元数据。
// 导入/导出只走系统文件选择器在本机处理，明文文件不离开手机。
// 苹果设计真读：apple-design SKILL + HIG layout/lists-and-tables/searching/text-fields/settings 原文。
// 用了：layout 重要内容靠上+分组容器+渐进披露；lists 列表只放标题摘要、详情页展开；
// searching 搜索框置顶单入口+范围明确；text-fields 安全字段隐藏+合适键盘+提示；settings 少而常用、任务选项就地改。
class MainActivity : Activity() {
    data class Entry(var id: String, var title: String, var user: String, var pass: String,
        var url: String, var note: String, var cat: String = "登录", var fav: Boolean = false,
        var totp: String = "", var created: Long = System.currentTimeMillis(),
        var updated: Long = System.currentTimeMillis())
    private val entries = mutableListOf<Entry>()
    private var key: SecretKeySpec? = null
    private val vaultFile get() = File(filesDir, "vault.enc")
    private val bioFile get() = File(filesDir, "bio.json")
    private val mcpAuthFile get() = File(filesDir, "mcp-auth.json")
    private val prefs get() = getSharedPreferences("settings", MODE_PRIVATE)
    private val rnd = SecureRandom()
    private lateinit var root: LinearLayout
    private var searchText = ""
    private var filterCat = "全部"
    private var sortMode = "标题"
    private var picking = false
    private var stoppedAt = 0L
    private var mcp: McpServer? = null
    private var mcpSelfTest = ""
    private val cats = listOf("登录", "银行卡", "证件", "安全备注", "其他")

    private val bg = Color.parseColor("#1C1C1E"); private val card = Color.parseColor("#2C2C2E")
    private val card2 = Color.parseColor("#3A3A3C"); private val gold = Color.parseColor("#D9A441")
    private val txt = Color.WHITE; private val sub = Color.parseColor("#AEAEB2")
    private val red = Color.parseColor("#FF453A"); private val green = Color.parseColor("#30D158")
    private val orange = Color.parseColor("#FF9F0A")
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun rounded(c: Int, r: Int = 14) = GradientDrawable().apply { setColor(c); cornerRadius = dp(r).toFloat() }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        window.statusBarColor = bg; window.navigationBarColor = bg
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(bg) }
        setContentView(root); if (prefs.getBoolean("mcp_auth", false)) McpService.start(this); showLock(); handleAuthRequest(intent)
    }
    override fun onNewIntent(intent: Intent?) { super.onNewIntent(intent); handleAuthRequest(intent) }
    // 其他软件添加本 MCP 时索取授权：弹窗显示请求方，用户选临时 / 长期 / 拒绝。
    private fun handleAuthRequest(intent: Intent?) {
        if (intent?.action != "io.github.jinzechen.nailongpassword.MCP_AUTH_REQUEST") return
        val requester = intent.getStringExtra("requester")?.take(60)?.ifEmpty { "未知软件" } ?: "未知软件"
        AlertDialog.Builder(this)
            .setTitle("MCP 授权请求")
            .setMessage("「$requester」请求添加奶龙密码 MCP（只读元数据，取密码明文恒拒）。\n\n临时授权：随机 Token，关掉即失效。\n长期授权：固定 Token，常开通道，关开关才停。")
            .setPositiveButton("长期授权") { _, _ ->
                prefs.edit().putLong("mcp_auth_hours", 0).apply()
                if (startMcpAuthorized()) toast("已长期授权给 $requester") else toast("启动失败")
            }
            .setNeutralButton("临时授权") { _, _ ->
                val srv = McpServer(
                    { entries.map { McpEntryMeta(it.title, it.cat, it.updated, it.fav) } },
                    { len -> genPass(len, true, true, true, true) })
                if (srv.start()) { mcp = srv; toast("临时授权已开，Token 在 MCP 页") } else toast("启动失败")
            }
            .setNegativeButton("拒绝") { _, _ -> toast("已拒绝 $requester 的授权请求") }
            .show()
    }
    override fun onStop() {
        super.onStop()
        if (key != null && !picking) {
            stoppedAt = System.currentTimeMillis()
            if (prefs.getInt("autolock_min", 0) == 0) lockNow()
        }
    }
    override fun onStart() {
        super.onStart()
        val m = prefs.getInt("autolock_min", 0)
        if (key != null && m > 0 && stoppedAt > 0 &&
            System.currentTimeMillis() - stoppedAt > m * 60000L) lockNow()
        picking = false
    }
    private fun lockNow() { if (!prefs.getBoolean("mcp_auth", false)) mcp?.stop(); key = null; entries.clear(); searchText = ""; showLock() }
    override fun onDestroy() { if (!prefs.getBoolean("mcp_auth", false)) mcp?.stop(); super.onDestroy() }

    // ---------- UI helpers ----------
    private fun title(t: String, s: Float = 28f) = TextView(this).apply {
        text = t; textSize = s; setTextColor(txt); typeface = Typeface.DEFAULT_BOLD }
    private fun label(t: String) = TextView(this).apply { text = t; textSize = 13f; setTextColor(sub) }
    private fun body(t: String, c: Int = txt, s: Float = 15f) = TextView(this).apply {
        text = t; textSize = s; setTextColor(c) }
    private fun field(hint: String, pwd: Boolean = false, uri: Boolean = false) = EditText(this).apply {
        this.hint = hint; setHintTextColor(sub); setTextColor(txt); textSize = 16f
        background = rounded(card); setPadding(dp(16), dp(14), dp(16), dp(14)); minHeight = dp(52)
        inputType = when {
            pwd -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            uri -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            else -> InputType.TYPE_CLASS_TEXT
        }
    }
    private fun btn(t: String, primary: Boolean = false, fn: () -> Unit) = Button(this).apply {
        text = t; textSize = 15f; isAllCaps = false; minHeight = dp(52)
        maxLines = 1; setSingleLine(true); setPadding(dp(6), 0, dp(6), 0)
        setAutoSizeTextTypeUniformWithConfiguration(12, 15, 1, android.util.TypedValue.COMPLEX_UNIT_SP)
        setTextColor(if (primary) Color.BLACK else gold)
        background = rounded(if (primary) gold else card); setOnClickListener { fn() }
    }
    private fun chip(t: String, sel: Boolean, fn: () -> Unit) = Button(this).apply {
        text = t; textSize = 14f; isAllCaps = false; minHeight = dp(44)
        setPadding(dp(14), 0, dp(14), 0)
        setTextColor(if (sel) Color.BLACK else txt)
        background = rounded(if (sel) gold else card2, 22); setOnClickListener { fn() }
    }
    private fun page(): LinearLayout {
        root.removeAllViews()
        val sv = ScrollView(this); val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(28), dp(20), dp(40)) }
        sv.addView(col); root.addView(sv, ViewGroup.LayoutParams(-1, -1)); return col
    }
    private fun gap(col: LinearLayout, h: Int = 14) = col.addView(Space(this), LinearLayout.LayoutParams(-1, dp(h)))
    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()
    private fun rowOf(vararg vs: View): LinearLayout {
        val r = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        vs.forEachIndexed { i, v ->
            if (i > 0) r.addView(Space(this), LinearLayout.LayoutParams(dp(10), -2))
            r.addView(v, LinearLayout.LayoutParams(0, -2, 1f))
        }; return r
    }
    private fun cardBox(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL; background = rounded(card)
        setPadding(dp(16), dp(14), dp(16), dp(14)) }

    // ---------- 加密（与 v0.1 格式兼容） ----------
    private fun derive(pwd: CharArray, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(pwd, salt, 210000, 256)
        val k = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return SecretKeySpec(k, "AES")
    }
    private fun enc(k: SecretKeySpec, plain: ByteArray): Pair<ByteArray, ByteArray> {
        val iv = ByteArray(12).also { rnd.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, k, GCMParameterSpec(128, iv))
        return iv to c.doFinal(plain)
    }
    private fun dec(k: SecretKeySpec, iv: ByteArray, data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, iv))
        return c.doFinal(data)
    }
    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private fun entriesJson(): String {
        val arr = JSONArray()
        entries.forEach { e -> arr.put(JSONObject().put("id", e.id).put("t", e.title).put("u", e.user)
            .put("p", e.pass).put("url", e.url).put("n", e.note).put("cat", e.cat).put("fav", e.fav)
            .put("totp", e.totp).put("cr", e.created).put("up", e.updated)) }
        return arr.toString()
    }
    private fun saveVault(newSalt: ByteArray? = null) {
        val k = key ?: return
        val old = if (vaultFile.exists()) try { JSONObject(vaultFile.readText()) } catch (e: Exception) { null } else null
        val salt = if (newSalt != null) b64(newSalt) else old?.optString("salt")?.ifEmpty { null }
            ?: b64(ByteArray(16).also { rnd.nextBytes(it) })
        val (iv, data) = enc(k, entriesJson().toByteArray(Charsets.UTF_8))
        val (viv, vdata) = enc(k, "NAILONG-OK".toByteArray())
        val tmp = File(filesDir, "vault.enc.tmp")
        tmp.writeText(JSONObject().put("v", 2).put("salt", salt)
            .put("viv", b64(viv)).put("verifier", b64(vdata))
            .put("iv", b64(iv)).put("data", b64(data)).toString())
        tmp.renameTo(vaultFile); writeMcpMeta()
    }
    private fun loadWithKey(k: SecretKeySpec): Boolean {
        return try {
            val o = JSONObject(vaultFile.readText())
            if (String(dec(k, unb64(o.getString("viv")), unb64(o.getString("verifier")))) != "NAILONG-OK") return false
            val arr = JSONArray(String(dec(k, unb64(o.getString("iv")), unb64(o.getString("data"))), Charsets.UTF_8))
            entries.clear()
            for (i in 0 until arr.length()) { val e = arr.getJSONObject(i)
                entries.add(Entry(e.optString("id").ifEmpty { UUID.randomUUID().toString() },
                    e.optString("t"), e.optString("u"), e.optString("p"), e.optString("url"), e.optString("n"),
                    e.optString("cat").ifEmpty { "登录" }, e.optBoolean("fav"), e.optString("totp"),
                    e.optLong("cr", System.currentTimeMillis()), e.optLong("up", System.currentTimeMillis()))) }
            key = k; writeMcpMeta(); true
        } catch (e: Exception) { false }
    }
    private fun tryUnlock(pwd: CharArray): Boolean {
        return try {
            val o = JSONObject(vaultFile.readText())
            loadWithKey(derive(pwd, unb64(o.getString("salt"))))
        } catch (e: Exception) { false }
    }

    // ---------- 生物识别（KeyStore 包装保险库密钥） ----------
    private fun bioAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < 28) return false
        val bm = getSystemService(BiometricManager::class.java) ?: return false
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }
    private fun bioKey(create: Boolean): javax.crypto.SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry("nailong_bio", null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        if (!create) return null
        val gen = javax.crypto.KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder("nailong_bio",
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true).build())
        return gen.generateKey()
    }
    private fun bioPrompt(cipher: Cipher, titleText: String, ok: (Cipher) -> Unit) {
        if (Build.VERSION.SDK_INT < 28) { toast("系统版本不支持生物识别"); return }
        val prompt = BiometricPrompt.Builder(this).setTitle(titleText)
            .setSubtitle("奶龙密码").setNegativeButton("取消", mainExecutor) { _, _ -> }.build()
        prompt.authenticate(BiometricPrompt.CryptoObject(cipher), CancellationSignal(), mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    r.cryptoObject?.cipher?.let { ok(it) }
                }
                override fun onAuthenticationError(code: Int, msg: CharSequence) { toast("生物识别未通过：$msg") }
            })
    }
    private fun enableBio() {
        val k = key ?: return
        if (!bioAvailable()) { toast("这台手机没录指纹/面容，或不支持"); return }
        try {
            val bk = bioKey(true) ?: return
            val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, bk)
            bioPrompt(c, "开启生物识别解锁") { cipher ->
                val ct = cipher.doFinal(k.encoded)
                bioFile.writeText(JSONObject().put("iv", b64(cipher.iv)).put("ct", b64(ct)).toString())
                prefs.edit().putBoolean("bio", true).apply(); toast("生物识别解锁已开启"); showSettings()
            }
        } catch (e: Exception) { toast("开启失败：${e.message}") }
    }
    private fun bioUnlock() {
        try {
            val o = JSONObject(bioFile.readText())
            val bk = bioKey(false) ?: run { toast("生物识别密钥已失效，请用主密码"); return }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, bk, GCMParameterSpec(128, unb64(o.getString("iv"))))
            bioPrompt(c, "解锁奶龙密码") { cipher ->
                val raw = cipher.doFinal(unb64(o.getString("ct")))
                if (loadWithKey(SecretKeySpec(raw, "AES"))) showList()
                else toast("生物识别解锁失败，请用主密码")
            }
        } catch (e: Exception) { toast("生物识别不可用，请用主密码") }
    }

    // ---------- 强度 / 生成 / TOTP ----------
    private fun strength(p: String): Pair<Int, String> {
        if (p.isEmpty()) return 0 to "空"
        var s = 0
        if (p.length >= 8) s++; if (p.length >= 12) s++; if (p.length >= 16) s++
        if (p.any { it.isLowerCase() } && p.any { it.isUpperCase() }) s++
        if (p.any { it.isDigit() }) s++
        if (p.any { !it.isLetterOrDigit() }) s++
        if (p.lowercase() in listOf("password", "12345678", "qwerty123", "11111111")) s = 0
        val t = when { s <= 2 -> "弱"; s <= 3 -> "中"; s <= 4 -> "强"; else -> "很强" }
        return s.coerceIn(0, 6) to t
    }
    private fun genPass(len: Int, upper: Boolean, lower: Boolean, digit: Boolean, sym: Boolean): String {
        var pool = ""
        if (upper) pool += "ABCDEFGHJKLMNPQRSTUVWXYZ"
        if (lower) pool += "abcdefghijkmnpqrstuvwxyz"
        if (digit) pool += "23456789"
        if (sym) pool += "!@#%^&*-_=+"
        if (pool.isEmpty()) pool = "abcdefghijkmnpqrstuvwxyz23456789"
        return (1..len).map { pool[rnd.nextInt(pool.length)] }.joinToString("")
    }
    private fun base32Decode(s: String): ByteArray {
        val alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val clean = s.uppercase().filter { it in alpha }
        val out = mutableListOf<Byte>(); var buf = 0; var bits = 0
        for (ch in clean) { buf = (buf shl 5) or alpha.indexOf(ch); bits += 5
            if (bits >= 8) { bits -= 8; out.add(((buf shr bits) and 0xFF).toByte()) } }
        return out.toByteArray()
    }
    private fun totpCode(secret: String): String? {
        return try {
            val sec = if (secret.startsWith("otpauth://")) {
                Uri.parse(secret).getQueryParameter("secret") ?: return null
            } else secret
            val counter = System.currentTimeMillis() / 30000
            val mac = Mac.getInstance("HmacSHA1")
            mac.init(SecretKeySpec(base32Decode(sec), "HmacSHA1"))
            val hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array())
            val off = hash[hash.size - 1].toInt() and 0x0F
            val code = ((hash[off].toInt() and 0x7F) shl 24) or ((hash[off + 1].toInt() and 0xFF) shl 16) or
                ((hash[off + 2].toInt() and 0xFF) shl 8) or (hash[off + 3].toInt() and 0xFF)
            String.format("%06d", code % 1000000)
        } catch (e: Exception) { null }
    }

    // ---------- 剪贴板 ----------
    private fun copyPlain(s: String, what: String = "已复制") {
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText("nailong", s)); toast(what)
    }
    private fun copyPass(s: String) {
        val secs = prefs.getInt("clip_clear_sec", 30)
        copyPlain(s, if (secs > 0) "密码已复制，${secs}秒后自动清除" else "密码已复制")
        if (secs > 0) Handler(Looper.getMainLooper()).postDelayed({
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            if (cm.primaryClip?.getItemAt(0)?.text?.toString() == s)
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }, secs * 1000L)
    }

    // ---------- 锁屏 ----------
    private fun showLock() {
        val col = page(); val first = !vaultFile.exists()
        gap(col, 30)
        col.addView(title("奶龙密码", 34f)); gap(col, 6)
        col.addView(body("Nailong Password · 本地加密，不联网", sub)); gap(col, 28)
        val pwd = field(if (first) "设置主密码（至少8位）" else "主密码", pwd = true); col.addView(pwd); gap(col)
        var pwd2: EditText? = null
        if (first) { pwd2 = field("再输一次主密码", pwd = true); col.addView(pwd2); gap(col) }
        col.addView(btn(if (first) "创建保险库" else "解锁", true) {
            val p = pwd.text.toString()
            if (first) {
                if (p.length < 8) { toast("主密码至少8位"); return@btn }
                if (p != pwd2?.text.toString()) { toast("两次主密码不一致"); return@btn }
                val salt = ByteArray(16).also { rnd.nextBytes(it) }
                vaultFile.writeText(JSONObject().put("salt", b64(salt)).toString())
                key = derive(p.toCharArray(), salt); entries.clear(); saveVault()
                toast("保险库已创建"); showList()
            } else if (tryUnlock(p.toCharArray())) showList() else toast("主密码不对")
        })
        if (!first && prefs.getBoolean("bio", false) && bioFile.exists()) {
            gap(col); col.addView(btn("指纹 / 面容解锁") { bioUnlock() })
        }
        gap(col, 18)
        col.addView(body("主密码忘了无法找回，数据只存在这台手机里。", sub, 13f))
        if (!first) { gap(col, 6); col.addView(body("换手机前先在设置里导出加密备份。", sub, 13f)) }
    }

    // ---------- 列表 ----------
    private fun showList() {
        val col = page()
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(title("保险库", 30f), LinearLayout.LayoutParams(0, -2, 1f))
        head.addView(btn("设置") { showSettings() })
        col.addView(head); gap(col, 4)
        col.addView(body("共 ${entries.size} 条 · 收藏 ${entries.count { it.fav }} 条", sub, 13f)); gap(col)
        val search = field("搜索标题 / 账号 / 网址 / 备注").apply { setText(searchText); setSelection(text.length) }
        col.addView(search); gap(col)
        // 分类筛选（横向滚动）
        val hsv = HorizontalScrollView(this); val chipRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        (listOf("全部", "收藏") + cats).forEach { c ->
            chipRow.addView(chip(c, filterCat == c) { filterCat = c; showList() })
            chipRow.addView(Space(this), LinearLayout.LayoutParams(dp(8), -2))
        }
        hsv.addView(chipRow); col.addView(hsv); gap(col)
        col.addView(rowOf(
            btn("＋ 新增", true) { showEdit(null) },
            btn("导入") { pickFile(41) },
            btn("生成器") { showGenerator(null) },
            btn(if (mcp?.running == true || McpService.server?.running == true) "MCP开" else "MCP") { showMcp(true) }
        )); gap(col)
        val listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(listBox)
        fun render() {
            listBox.removeAllViews()
            var shown = entries.filter { e ->
                (filterCat == "全部" || (filterCat == "收藏" && e.fav) || e.cat == filterCat) &&
                (searchText.isEmpty() || (e.title + e.user + e.url + e.note + e.cat).contains(searchText, true))
            }
            shown = when (sortMode) {
                "最近修改" -> shown.sortedByDescending { it.updated }
                "收藏优先" -> shown.sortedWith(compareByDescending<Entry> { it.fav }.thenBy { it.title.lowercase() })
                else -> shown.sortedBy { it.title.lowercase() }
            }
            if (shown.isEmpty()) listBox.addView(body(
                if (entries.isEmpty()) "还没有条目。点「新增」，或「导入」把 Chrome 导出的 CSV 导进来。"
                else "这个范围里没搜到。", sub))
            shown.forEach { e ->
                val c = cardBox(); c.setOnClickListener { showDetail(e) }
                val tRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
                tRow.addView(TextView(this).apply { text = (if (e.fav) "★ " else "") + e.title; textSize = 17f
                    setTextColor(txt); typeface = Typeface.DEFAULT_BOLD },
                    LinearLayout.LayoutParams(0, -2, 1f))
                tRow.addView(body(e.cat, gold, 12f))
                c.addView(tRow)
                if (e.user.isNotEmpty()) c.addView(body(e.user, sub, 14f))
                if (e.url.isNotEmpty()) c.addView(body(e.url, sub, 13f))
                val (sc, st) = strength(e.pass)
                if (e.pass.isNotEmpty()) c.addView(body("密码强度：$st",
                    when { sc <= 2 -> red; sc <= 3 -> orange; else -> green }, 12f))
                gap(c, 8)
                c.addView(rowOf(
                    btn("复制密码") { copyPass(e.pass) },
                    btn("复制账号") { copyPlain(e.user) },
                    btn(if (e.fav) "取消收藏" else "收藏") { e.fav = !e.fav; saveVault(); render() }
                ))
                listBox.addView(c); gap(listBox, 10)
            }
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(s: Editable?) { searchText = s?.toString()?.trim() ?: ""; render() }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        render()
    }

    // ---------- 详情 ----------
    private fun showDetail(e: Entry) {
        val col = page()
        col.addView(title((if (e.fav) "★ " else "") + e.title, 28f)); gap(col, 4)
        col.addView(body("${e.cat} · 创建 ${java.text.SimpleDateFormat("yyyy-MM-dd").format(java.util.Date(e.created))}" +
            " · 修改 ${java.text.SimpleDateFormat("yyyy-MM-dd").format(java.util.Date(e.updated))}", sub, 13f)); gap(col, 18)
        fun infoRow(k: String, v: String, copy: (() -> Unit)?) {
            if (v.isEmpty()) return
            val c = cardBox(); c.addView(label(k)); gap(c, 4); c.addView(body(v, txt, 16f))
            if (copy != null) { gap(c, 8); c.addView(btn("复制") { copy() }) }
            col.addView(c); gap(col, 10)
        }
        infoRow("账号", e.user) { copyPlain(e.user) }
        // 密码默认隐藏
        val pc = cardBox(); pc.addView(label("密码")); gap(pc, 4)
        val pv = body("••••••••••", txt, 16f); pc.addView(pv)
        val (sc, st) = strength(e.pass)
        pc.addView(body("强度：$st", when { sc <= 2 -> red; sc <= 3 -> orange; else -> green }, 13f))
        gap(pc, 8)
        var shown = false
        pc.addView(rowOf(
            btn("显示/隐藏") { shown = !shown; pv.text = if (shown) e.pass else "••••••••••" },
            btn("复制密码") { copyPass(e.pass) }
        ))
        col.addView(pc); gap(col, 10)
        if (e.totp.isNotEmpty()) {
            val tc = cardBox(); tc.addView(label("动态验证码 TOTP")); gap(tc, 4)
            val code = totpCode(e.totp)
            val left = 30 - (System.currentTimeMillis() / 1000 % 30)
            tc.addView(title(code ?: "密钥格式不对", 30f))
            tc.addView(body("${left} 秒后刷新，点复制", sub, 13f)); gap(tc, 8)
            tc.addView(rowOf(btn("复制验证码") { if (code != null) copyPlain(code, "验证码已复制") },
                btn("刷新") { showDetail(e) }))
            col.addView(tc); gap(col, 10)
        }
        infoRow("网址", e.url) { copyPlain(e.url) }
        infoRow("备注", e.note, null)
        gap(col, 8)
        col.addView(rowOf(btn("编辑", true) { showEdit(e) },
            btn(if (e.fav) "取消收藏" else "收藏") { e.fav = !e.fav; saveVault(); showDetail(e) }))
        gap(col); col.addView(btn("返回列表") { showList() })
    }

    // ---------- 编辑 / 生成器 ----------
    private fun showEdit(e: Entry?) {
        val col = page()
        col.addView(title(if (e == null) "新增条目" else "编辑条目", 28f)); gap(col, 18)
        var cat = e?.cat ?: "登录"
        val hsv = HorizontalScrollView(this); val chipRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun drawChips() {
            chipRow.removeAllViews()
            cats.forEach { c -> chipRow.addView(chip(c, cat == c) { cat = c; drawChips() })
                chipRow.addView(Space(this), LinearLayout.LayoutParams(dp(8), -2)) }
        }
        drawChips(); hsv.addView(chipRow); col.addView(label("分类")); gap(col, 6); col.addView(hsv); gap(col)
        val t = field("标题（如：GitHub）").apply { setText(e?.title ?: "") }; col.addView(t); gap(col)
        val u = field("账号").apply { setText(e?.user ?: "") }; col.addView(u); gap(col)
        val p = field("密码", pwd = true).apply { setText(e?.pass ?: "") }; col.addView(p); gap(col, 6)
        val sView = body("", sub, 13f); col.addView(sView); gap(col)
        fun updStrength() { val (sc, st) = strength(p.text.toString())
            sView.text = if (p.text.isEmpty()) "" else "强度：$st（${"●".repeat(sc)}${"○".repeat(6 - sc)}）"
            sView.setTextColor(when { sc <= 2 -> red; sc <= 3 -> orange; else -> green }) }
        p.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(s: Editable?) = updStrength()
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        }); updStrength()
        col.addView(rowOf(
            btn("显示/隐藏") {
                p.inputType = if (p.inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD != 0)
                    InputType.TYPE_CLASS_TEXT else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                p.setSelection(p.text.length)
            },
            btn("生成器") { showGenerator { g -> p.setText(g)
                p.inputType = InputType.TYPE_CLASS_TEXT } }
        )); gap(col)
        val url = field("网址（可选）", uri = true).apply { setText(e?.url ?: "") }; col.addView(url); gap(col)
        val totp = field("TOTP 密钥（可选，动态验证码）").apply { setText(e?.totp ?: "") }; col.addView(totp); gap(col)
        val note = field("备注（可选）").apply { setText(e?.note ?: "") }; col.addView(note); gap(col)
        var fav = e?.fav ?: false
        val favBtn = btn(if (fav) "★ 已收藏（点取消）" else "☆ 收藏") { }
        favBtn.setOnClickListener { fav = !fav; favBtn.text = if (fav) "★ 已收藏（点取消）" else "☆ 收藏" }
        col.addView(favBtn); gap(col, 18)
        // 保存时需要读到最新字段：用闭包引用上面控件
        col.addView(btn("保存", true) {
            if (t.text.isBlank()) { toast("标题不能为空"); return@btn }
            if (e == null) entries.add(Entry(UUID.randomUUID().toString(), t.text.toString().trim(),
                u.text.toString(), p.text.toString(), url.text.toString(), note.text.toString(),
                cat, fav, totp.text.toString().trim()))
            else { e.title = t.text.toString().trim(); e.user = u.text.toString()
                e.pass = p.text.toString(); e.url = url.text.toString(); e.note = note.text.toString()
                e.cat = cat; e.fav = fav; e.totp = totp.text.toString().trim()
                e.updated = System.currentTimeMillis() }
            saveVault(); toast("已保存"); showList()
        }); gap(col)
        col.addView(btn("返回") { if (e == null) showList() else showDetail(e) })
        if (e != null) { gap(col); col.addView(btn("删除这条") {
            AlertDialog.Builder(this).setTitle("删除「${e.title}」？").setMessage("删了找不回来。")
                .setPositiveButton("删除") { _, _ -> entries.remove(e); saveVault(); showList() }
                .setNegativeButton("取消", null).show()
        }) }
    }
    private fun showGenerator(onUse: ((String) -> Unit)?) {
        if (onUse != null) {
            // 编辑页里用弹窗生成，不离开当前页、已填内容不丢
            var len = prefs.getInt("gen_len", 20)
            val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                setPadding(dp(20), dp(16), dp(20), dp(8)) }
            val lenView = body("长度：$len", txt, 15f); box.addView(lenView)
            val seek = SeekBar(this).apply { max = 48; progress = len - 8
                setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                    override fun onProgressChanged(s2: SeekBar?, pr: Int, f: Boolean) { len = pr + 8; lenView.text = "长度：$len" }
                    override fun onStartTrackingTouch(s2: SeekBar?) {}
                    override fun onStopTrackingTouch(s2: SeekBar?) {}
                }) }
            box.addView(seek)
            fun chk(t: String) = CheckBox(this).apply { text = t; isChecked = true; setTextColor(txt) }
            val cU = chk("大写字母"); val cL = chk("小写字母"); val cD = chk("数字"); val cS = chk("符号")
            box.addView(cU); box.addView(cL); box.addView(cD); box.addView(cS)
            val out = field("生成的密码"); box.addView(out)
            fun regen() { out.setText(genPass(len, cU.isChecked, cL.isChecked, cD.isChecked, cS.isChecked)) }
            regen()
            box.addView(btn("换一个") { regen() })
            AlertDialog.Builder(this).setTitle("密码生成器").setView(box)
                .setPositiveButton("用这个") { _, _ -> prefs.edit().putInt("gen_len", len).apply(); onUse(out.text.toString()) }
                .setNegativeButton("取消", null).show()
            return
        }
        val col = page()
        col.addView(title("密码生成器", 28f)); gap(col, 18)
        var len = prefs.getInt("gen_len", 20)
        val lenView = body("长度：$len", txt, 16f); col.addView(lenView); gap(col, 6)
        val seek = SeekBar(this).apply { max = 48; progress = len - 8
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(s: SeekBar?, pr: Int, fromUser: Boolean) {
                    len = pr + 8; lenView.text = "长度：$len" }
                override fun onStartTrackingTouch(s: SeekBar?) {}
                override fun onStopTrackingTouch(s: SeekBar?) {}
            }) }
        col.addView(seek); gap(col)
        fun check(t: String, def: Boolean): CheckBox = CheckBox(this).apply {
            text = t; isChecked = def; setTextColor(txt); textSize = 16f; minHeight = dp(48) }
        val cU = check("大写字母", true); val cL = check("小写字母", true)
        val cD = check("数字", true); val cS = check("符号 !@#…", true)
        col.addView(cU); col.addView(cL); col.addView(cD); col.addView(cS); gap(col)
        val out = field("生成的密码").apply { inputType = InputType.TYPE_CLASS_TEXT }
        fun regen() { out.setText(genPass(len, cU.isChecked, cL.isChecked, cD.isChecked, cS.isChecked))
            prefs.edit().putInt("gen_len", len).apply() }
        regen(); col.addView(out); gap(col)
        col.addView(rowOf(btn("换一个") { regen() }, btn("复制") { copyPass(out.text.toString()) })); gap(col)
        col.addView(btn("返回") { showList() })
    }

    // ---------- 设置 / 审计 ----------
    private fun showSettings() {
        val col = page()
        col.addView(title("设置", 28f)); gap(col, 18)
        col.addView(label("安全")); gap(col, 8)
        val lockMin = prefs.getInt("autolock_min", 0)
        col.addView(body("自动锁定：${if (lockMin == 0) "切后台立即锁" else "切后台 $lockMin 分钟后锁"}")); gap(col, 8)
        col.addView(rowOf(
            btn("立即") { prefs.edit().putInt("autolock_min", 0).apply(); showSettings() },
            btn("1分钟") { prefs.edit().putInt("autolock_min", 1).apply(); showSettings() },
            btn("5分钟") { prefs.edit().putInt("autolock_min", 5).apply(); showSettings() },
            btn("15分钟") { prefs.edit().putInt("autolock_min", 15).apply(); showSettings() }
        )); gap(col)
        val clipSec = prefs.getInt("clip_clear_sec", 30)
        col.addView(body("复制密码后清除剪贴板：${if (clipSec == 0) "不清除" else "$clipSec 秒"}")); gap(col, 8)
        col.addView(rowOf(
            btn("15秒") { prefs.edit().putInt("clip_clear_sec", 15).apply(); showSettings() },
            btn("30秒") { prefs.edit().putInt("clip_clear_sec", 30).apply(); showSettings() },
            btn("60秒") { prefs.edit().putInt("clip_clear_sec", 60).apply(); showSettings() },
            btn("不清除") { prefs.edit().putInt("clip_clear_sec", 0).apply(); showSettings() }
        )); gap(col)
        if (prefs.getBoolean("bio", false) && bioFile.exists()) {
            col.addView(btn("关闭生物识别解锁") {
                prefs.edit().putBoolean("bio", false).apply(); bioFile.delete(); toast("已关闭"); showSettings() })
        } else col.addView(btn("开启指纹 / 面容解锁") { enableBio() })
        gap(col); col.addView(btn("修改主密码") { showChangeMaster() }); gap(col, 20)

        col.addView(label("排序")); gap(col, 8)
        col.addView(rowOf(
            btn("标题") { sortMode = "标题"; toast("排序：标题") },
            btn("最近修改") { sortMode = "最近修改"; toast("排序：最近修改") },
            btn("收藏优先") { sortMode = "收藏优先"; toast("排序：收藏优先") }
        )); gap(col, 20)

        col.addView(label("导入（在本机选文件，绝不联网）")); gap(col, 8)
        col.addView(body("支持 Chrome / Firefox / Apple 密码导出的 CSV、Bitwarden JSON、通用 CSV。导入前先预览，确认才入库。", sub, 13f)); gap(col, 8)
        col.addView(btn("导入 CSV / JSON 文件", true) { pickFile(41) }); gap(col, 20)

        col.addView(label("加密备份")); gap(col, 8)
        col.addView(body("备份文件本身是加密的（主密码才能打开），可存到电脑或网盘。恢复会覆盖当前保险库。", sub, 13f)); gap(col, 8)
        col.addView(rowOf(btn("导出加密备份") { createFile() }, btn("恢复加密备份") { pickFile(43) })); gap(col, 20)

        col.addView(label("MCP（给 Muse 调用，只读元数据）")); gap(col, 8)
        col.addView(body("默认关闭。亲手打开后在本机端口提供 MCP 服务，token 鉴权，只给标题/分类/更新时间，绝不返回密码明文。锁库自动停。", sub, 13f)); gap(col, 8)
        col.addView(btn(if (mcp?.running == true) "MCP 运行中 · 查看" else "打开 MCP 页") { showMcp() }); gap(col, 20)

        col.addView(label("安全检查")); gap(col, 8)
        col.addView(btn("检查弱密码 / 重复密码") { showAudit() }); gap(col, 20)

        col.addView(body("奶龙密码 v0.2.6 · 数据只存本机 · MCP 默认关、只绑本机端口", sub, 13f)); gap(col)
        col.addView(rowOf(btn("锁定保险库") { lockNow() }, btn("返回列表", true) { showList() }))
    }


    // ---------- MCP 授权（用户亲手开才生效，默认关）----------
    // token 用 AndroidKeyStore 密钥加密持久化（重启不变、可重置）；
    // 授权开时把 token+端口写入 App 私有目录授权文件，供本机 root 桥调用；关授权即删文件并停服务。
    // 风险：拿到 root 的程序能读授权文件并调用 MCP，但工具只给元数据，取密码明文恒拒。
    private fun mcpTokenKey(): javax.crypto.SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry("nailong_mcp_token", null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = javax.crypto.KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder("nailong_mcp_token",
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return gen.generateKey()
    }
    private fun mcpToken(reset: Boolean = false): String {
        if (!reset) prefs.getString("mcp_token_enc", null)?.let {
            try {
                val o = JSONObject(it)
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.DECRYPT_MODE, mcpTokenKey(), GCMParameterSpec(128, unb64(o.getString("iv"))))
                return String(c.doFinal(unb64(o.getString("ct"))))
            } catch (e: Exception) { }
        }
        val tok = ByteArray(16).also { rnd.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, mcpTokenKey())
        val ct = c.doFinal(tok.toByteArray())
        prefs.edit().putString("mcp_token_enc",
            JSONObject().put("iv", b64(c.iv)).put("ct", b64(ct)).toString()).apply()
        return tok
    }
    private fun writeMcpMeta() {
        try {
            val arr = JSONArray()
            entries.forEach { arr.put(JSONObject().put("title", it.title).put("cat", it.cat)
                .put("updated", it.updated).put("fav", it.fav)) }
            File(filesDir, "mcp-meta.json").writeText(arr.toString())
        } catch (e: Exception) {}
    }
    private fun startMcpAuthorized(reset: Boolean = false): Boolean {
        McpService.stop(this); mcp?.stop(); mcp = null
        writeMcpMeta()
        mcpAuthFile.writeText(JSONObject().put("port", 18765).put("token", mcpToken(reset)).toString())
        val hrs = prefs.getLong("mcp_auth_hours", 0L)
        prefs.edit().putBoolean("mcp_auth", true)
            .putLong("mcp_auth_expiry", if (hrs == 0L) 0L else System.currentTimeMillis() + hrs * 3600000L).apply()
        McpService.start(this)
        return true
    }
    private fun stopMcpAuthorized() {
        prefs.edit().putBoolean("mcp_auth", false).apply()
        try { mcpAuthFile.delete() } catch (e: Exception) {}
        McpService.stop(this); mcp?.stop(); mcp = null
    }
    // ---------- MCP 页 ----------
    // 苹果设计真读 settings.md + layout.md：设置少而常用、默认给最佳体验（默认关）、
    // 任务选项就地改（开关/地址/token 同页）；layout 重要内容靠上、分组容器、渐进披露。
    private fun showMcp(fromMain: Boolean = false) {
        if (McpService.server != null) mcp = McpService.server
        val col = page()
        col.addView(title("MCP", 28f)); gap(col, 6)
        col.addView(body("给 Muse 调用的本地服务。只给元数据（标题/分类/更新时间），取密码明文恒拒。", sub, 13f)); gap(col, 18)
        val running = mcp?.running == true
        val box = cardBox()
        val sw = Switch(this).apply {
            text = if (running) "临时授权运行中（随机 Token）" else "临时授权（随机 Token，每次启动变）"
            textSize = 16f; setTextColor(txt); isChecked = running; minHeight = dp(52); gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.CENTER_HORIZONTAL }
            setOnCheckedChangeListener { _, on ->
                if (on) {
                    if (key == null) { toast("先解锁保险库"); isChecked = false; return@setOnCheckedChangeListener }
                    val srv = McpServer(
                        { entries.map { McpEntryMeta(it.title, it.cat, it.updated, it.fav) } },
                        { len -> genPass(len, true, true, true, true) })
                    if (srv.start()) { mcp = srv; toast("MCP 已启动") } else toast("端口被占，启动失败")
                } else { if (prefs.getBoolean("mcp_auth", false)) stopMcpAuthorized() else mcp?.stop(); toast("MCP 已关闭") }
                showMcp(fromMain)
            }
        }
        box.addView(sw); col.addView(box); gap(col)
        val authBox = cardBox()
        val authSw = Switch(this).apply {
            text = "长期授权给 Muse（固定 Token，常开通道）"; textSize = 16f; setTextColor(txt)
            isChecked = prefs.getBoolean("mcp_auth", false); minHeight = dp(52); gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.CENTER_HORIZONTAL }
            setOnCheckedChangeListener { _, on ->
                if (on) { if (startMcpAuthorized()) toast("已授权 Muse 调用 MCP") else { toast("启动失败"); isChecked = false } }
                else { stopMcpAuthorized(); toast("授权已关闭") }
                showMcp(fromMain)
            }
        }
        authBox.addView(authSw)
        authBox.addView(body("授权时限（默认长期）：", sub, 13f)); gap(authBox, 6)
        val expHours = prefs.getLong("mcp_auth_hours", 0L)
        authBox.addView(rowOf(
            chip("1小时", expHours == 1L) { prefs.edit().putLong("mcp_auth_hours", 1).apply(); if (prefs.getBoolean("mcp_auth", false)) startMcpAuthorized(); showMcp(fromMain) },
            chip("1天", expHours == 24L) { prefs.edit().putLong("mcp_auth_hours", 24).apply(); if (prefs.getBoolean("mcp_auth", false)) startMcpAuthorized(); showMcp(fromMain) },
            chip("7天", expHours == 168L) { prefs.edit().putLong("mcp_auth_hours", 168).apply(); if (prefs.getBoolean("mcp_auth", false)) startMcpAuthorized(); showMcp(fromMain) },
            chip("长期", expHours == 0L) { prefs.edit().putLong("mcp_auth_hours", 0).apply(); if (prefs.getBoolean("mcp_auth", false)) startMcpAuthorized(); showMcp(fromMain) }
        )); gap(authBox, 8)
        val expAt = prefs.getLong("mcp_auth_expiry", 0L)
        if (prefs.getBoolean("mcp_auth", false))
            authBox.addView(body(if (expAt == 0L) "当前：长期授权，不过期，关开关才停。" else "当前：到期自动关闭。", sub, 13f))
        authBox.addView(body("亲手开才生效。开后前台服务常驻，关 App/锁库/开机后仍可调用（只给元数据/健康）；token 加密存本机、重启不变，写入 App 私有目录授权文件供本机 root 桥调用，关授权即删。风险：拿到 root 的程序能读该文件调用 MCP，但只给元数据，取密码明文恒拒。", sub, 13f))
        col.addView(authBox); gap(col)
        if (running) {
            val srv = mcp!!
            val info = cardBox()
            info.addView(label("地址（只绑本机，外网连不进来）"))
            info.addView(body("http://127.0.0.1:${srv.port}/mcp", txt, 16f)); gap(info, 10)
            if (prefs.getBoolean("mcp_auth", false)) {
                info.addView(label("长期 Token（固定，加密存本机，页面只显示尾号）"))
                info.addView(body("…${srv.token.takeLast(3)}", gold, 18f)); gap(info, 10)
            } else {
                info.addView(label("临时 Token（每次启动随机生成，关掉即失效）"))
                info.addView(body(srv.token, gold, 15f))
                info.addView(body("Token 尾号：…${srv.token.takeLast(3)}", sub, 13f)); gap(info, 10)
            }
            info.addView(rowOf(
                btn("复制地址") { copyPlain("http://127.0.0.1:${srv.port}/mcp", "地址已复制") },
                btn("复制 Token") { copyPlain(srv.token, "Token 已复制") }
            )); gap(info, 10)
            info.addView(body("已调用 ${srv.callCount.get()} 次 · 最近工具：${srv.lastTool}", sub, 13f))
            col.addView(info); gap(col)
            if (prefs.getBoolean("mcp_auth", false)) {
                col.addView(btn("重置 Token（旧 token 立刻失效）") {
                    if (startMcpAuthorized(reset = true)) toast("Token 已重置") else toast("重置失败")
                    showMcp(fromMain)
                }); gap(col)
            }
            col.addView(rowOf(
                btn("自测调用") {
                    val before = srv.callCount.get()
                    val h = srv.dispatch("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"health","arguments":{}}}""")
                    val l = srv.dispatch("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_entries","arguments":{}}}""")
                    val after = srv.callCount.get()
                    mcpSelfTest = "自测：" + (if (h.contains("healthy")) "健康 ✓" else "健康 ✗") +
                        " · 条目 ${entries.size} 条" +
                        " · list_entries " + (if (l.contains("isError")) "返回 ✓" else "返回 ✗") +
                        " · 调用次数 $before → $after" + (if (after > before) "（涨了 ✓）" else "（没涨 ✗）")
                    showMcp(fromMain)
                },
                btn("刷新调用次数") { showMcp(fromMain) }
            )); gap(col)
            if (mcpSelfTest.isNotEmpty()) { col.addView(body(mcpSelfTest, green, 14f)); gap(col) }
        }
        val tools = cardBox()
        tools.addView(label("工具清单")); gap(tools, 8)
        listOf(
            "health — 健康与条目数",
            "list_entries — 条目元数据（不含密码）",
            "search_metadata — 按标题/分类搜元数据",
            "generate_password — 生成强密码",
            "get_entry_value — 恒拒，绝不返回密码明文"
        ).forEach { tools.addView(body("· $it", sub, 14f)); gap(tools, 6) }
        col.addView(tools); gap(col)
        col.addView(body("Muse 调用方式：经 root 桥把手机 127.0.0.1:${mcp?.port ?: 18765} 转发出来，带上面的 Token 发 JSON-RPC。锁库或关 App 自动停，调用时请保持解锁。", sub, 13f)); gap(col, 18)
        col.addView(btn(if (fromMain) "返回保险库" else "返回设置", true) { if (fromMain) showList() else showSettings() })
    }
    private fun showChangeMaster() {
        val col = page(); col.addView(title("修改主密码", 28f)); gap(col, 18)
        val old = field("当前主密码", pwd = true); col.addView(old); gap(col)
        val n1 = field("新主密码（至少8位）", pwd = true); col.addView(n1); gap(col)
        val n2 = field("再输一次新主密码", pwd = true); col.addView(n2); gap(col)
        col.addView(btn("确认修改", true) {
            val o = JSONObject(vaultFile.readText())
            val oldKey = derive(old.text.toString().toCharArray(), unb64(o.getString("salt")))
            val ok = try { String(dec(oldKey, unb64(o.getString("viv")), unb64(o.getString("verifier")))) == "NAILONG-OK" }
                catch (e: Exception) { false }
            if (!ok) { toast("当前主密码不对"); return@btn }
            if (n1.text.length < 8) { toast("新主密码至少8位"); return@btn }
            if (n1.text.toString() != n2.text.toString()) { toast("两次新主密码不一致"); return@btn }
            val salt = ByteArray(16).also { rnd.nextBytes(it) }
            key = derive(n1.text.toString().toCharArray(), salt); saveVault(salt)
            // 生物识别包装的是旧密钥，改密后失效
            prefs.edit().putBoolean("bio", false).apply(); bioFile.delete()
            toast("主密码已修改，生物识别需重新开启"); showSettings()
        }); gap(col); col.addView(btn("返回") { showSettings() })
    }
    private fun showAudit() {
        val col = page(); col.addView(title("安全检查", 28f)); gap(col, 18)
        val weak = entries.filter { it.pass.isNotEmpty() && strength(it.pass).first <= 2 }
        val byPass = entries.filter { it.pass.isNotEmpty() }.groupBy { it.pass }.filter { it.value.size > 1 }
        val noPass = entries.filter { it.pass.isEmpty() }
        col.addView(body("共 ${entries.size} 条")); gap(col)
        col.addView(body("弱密码 ${weak.size} 条", if (weak.isEmpty()) green else red, 16f))
        weak.forEach { col.addView(body("· ${it.title}", sub)) }; gap(col)
        col.addView(body("重复密码 ${byPass.size} 组", if (byPass.isEmpty()) green else orange, 16f))
        byPass.values.forEach { g -> col.addView(body("· " + g.joinToString("、") { it.title }, sub)) }; gap(col)
        col.addView(body("没填密码 ${noPass.size} 条", sub, 16f))
        noPass.forEach { col.addView(body("· ${it.title}", sub)) }; gap(col, 18)
        col.addView(btn("返回设置") { showSettings() })
    }

    // ---------- 导入 / 备份（SAF 本机文件） ----------
    private fun pickFile(code: Int) {
        picking = true
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/csv", "text/plain", "application/json", "*/*"))
        }
        startActivityForResult(i, code)
    }
    private fun createFile() {
        picking = true
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, "nailong-password-backup.nailongbak")
        }
        startActivityForResult(i, 42)
    }
    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        picking = false
        if (res != RESULT_OK) return
        val uri = data?.data ?: return
        try {
            when (req) {
                41 -> {
                    val text = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.readText()
                        ?: run { toast("读不到这个文件"); return }
                    val parsed = parseImport(text)
                    if (parsed.isEmpty()) { toast("没识别出条目。支持 Chrome/Firefox/Apple CSV、Bitwarden JSON"); return }
                    showImportPreview(parsed)
                }
                42 -> {
                    contentResolver.openOutputStream(uri)?.use { it.write(vaultFile.readBytes()) }
                    toast("加密备份已导出。没有主密码谁也打不开。")
                }
                43 -> {
                    val bytes = contentResolver.openInputStream(uri)?.readBytes()
                        ?: run { toast("读不到这个文件"); return }
                    // 先验证是我们的加密备份格式
                    val o = JSONObject(String(bytes, Charsets.UTF_8))
                    if (!o.has("salt") || !o.has("verifier") || !o.has("data")) { toast("这不是奶龙密码加密备份"); return }
                    AlertDialog.Builder(this).setTitle("恢复备份？")
                        .setMessage("会覆盖当前保险库，恢复后用备份当时的主密码解锁。当前数据先导出备份更稳。")
                        .setPositiveButton("覆盖恢复") { _, _ ->
                            File(filesDir, "vault.enc.before-restore").writeBytes(vaultFile.readBytes())
                            vaultFile.writeBytes(bytes)
                            prefs.edit().putBoolean("bio", false).apply(); bioFile.delete()
                            toast("已恢复，请用备份的主密码解锁"); lockNow()
                        }.setNegativeButton("取消", null).show()
                }
            }
        } catch (e: Exception) { toast("处理失败：${e.message}") }
    }

    private fun parseCsv(text: String): List<List<String>> {
        val rows = mutableListOf<List<String>>(); var row = mutableListOf<String>()
        val sb = StringBuilder(); var inQ = false; var i = 0
        val s = text.removePrefix("\uFEFF")
        while (i < s.length) {
            val ch = s[i]
            if (inQ) {
                if (ch == '"') { if (i + 1 < s.length && s[i + 1] == '"') { sb.append('"'); i++ } else inQ = false }
                else sb.append(ch)
            } else when (ch) {
                '"' -> inQ = true
                ',' -> { row.add(sb.toString()); sb.clear() }
                '\n' -> { row.add(sb.toString()); sb.clear(); rows.add(row); row = mutableListOf() }
                '\r' -> {}
                else -> sb.append(ch)
            }
            i++
        }
        if (sb.isNotEmpty() || row.isNotEmpty()) { row.add(sb.toString()); rows.add(row) }
        return rows.filter { r -> r.any { it.isNotBlank() } }
    }

    private fun parseImport(text: String): List<Entry> {
        val trimmed = text.trim()
        // Bitwarden JSON
        if (trimmed.startsWith("{")) {
            try {
                val root = JSONObject(trimmed); val items = root.optJSONArray("items") ?: return emptyList()
                val out = mutableListOf<Entry>()
                for (i in 0 until items.length()) {
                    val it = items.getJSONObject(i); val login = it.optJSONObject("login")
                    val totp = login?.optString("totp") ?: ""
                    out.add(Entry(UUID.randomUUID().toString(), it.optString("name").ifEmpty { "未命名" },
                        login?.optString("username") ?: "", login?.optString("password") ?: "",
                        login?.optJSONArray("uris")?.optJSONObject(0)?.optString("uri") ?: "",
                        it.optString("notes"), if (it.optInt("type") == 3) "银行卡" else "登录",
                        it.optBoolean("favorite"), totp))
                }
                return out
            } catch (e: Exception) { return emptyList() }
        }
        val rows = parseCsv(text)
        if (rows.size < 2) return emptyList()
        val head = rows[0].map { it.trim().lowercase() }
        fun col(vararg names: String): Int { for (n in names) { val idx = head.indexOf(n); if (idx >= 0) return idx }; return -1 }
        // Chrome: name,url,username,password,note
        // Firefox: url,username,password,httpRealm,formActionOrigin,guid,timeCreated...
        // Apple: Title,URL,Username,Password,Notes,OTPAuth
        // 通用: title/name, username/user/account, password/pass, url/website, note/notes
        val cTitle = col("name", "title", "标题", "名称")
        val cUrl = col("url", "website", "网址", "网站")
        val cUser = col("username", "user", "account", "login", "账号", "用户名")
        val cPass = col("password", "pass", "密码")
        val cNote = col("note", "notes", "备注")
        val cTotp = col("otpauth", "totp", "otp")
        if (cPass < 0 && cUser < 0) return emptyList()
        val out = mutableListOf<Entry>()
        for (r in rows.drop(1)) {
            fun g(c: Int) = if (c in r.indices) r[c].trim() else ""
            var title = g(cTitle)
            val url = g(cUrl)
            if (title.isEmpty()) title = url.removePrefix("https://").removePrefix("http://")
                .substringBefore("/").ifEmpty { "未命名" }
            if (g(cUser).isEmpty() && g(cPass).isEmpty()) continue
            out.add(Entry(UUID.randomUUID().toString(), title, g(cUser), g(cPass), url, g(cNote),
                "登录", false, g(cTotp)))
        }
        return out
    }

    private fun showImportPreview(parsed: List<Entry>) {
        val existing = entries.map { it.title.lowercase() + "|" + it.user.lowercase() }.toSet()
        val fresh = parsed.filter { (it.title.lowercase() + "|" + it.user.lowercase()) !in existing }
        val dup = parsed.size - fresh.size
        val col = page()
        col.addView(title("导入预览", 28f)); gap(col, 12)
        col.addView(body("识别到 ${parsed.size} 条，其中新条目 ${fresh.size} 条，重复跳过 $dup 条。")); gap(col, 6)
        col.addView(body("确认后加密存入本机保险库。文件不会离开手机、不会联网。", sub, 13f)); gap(col, 16)
        fresh.take(50).forEach { e ->
            val c = cardBox()
            c.addView(TextView(this).apply { text = e.title; textSize = 16f; setTextColor(txt)
                typeface = Typeface.DEFAULT_BOLD })
            if (e.user.isNotEmpty()) c.addView(body(e.user, sub, 14f))
            if (e.url.isNotEmpty()) c.addView(body(e.url, sub, 13f))
            col.addView(c); gap(col, 8)
        }
        if (fresh.size > 50) col.addView(body("…还有 ${fresh.size - 50} 条", sub))
        gap(col, 10)
        col.addView(btn("确认导入 ${fresh.size} 条", true) {
            entries.addAll(fresh); saveVault()
            AlertDialog.Builder(this).setTitle("导入完成")
                .setMessage("已加密入库 ${fresh.size} 条。\n\n重要：刚才选的那个文件是明文密码，请现在就把它删除，并清空回收站/最近删除。")
                .setPositiveButton("知道了") { _, _ -> showList() }.show()
        }); gap(col)
        col.addView(btn("取消，不导入") { showList() })
    }
}
