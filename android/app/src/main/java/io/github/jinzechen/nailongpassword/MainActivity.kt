package io.github.jinzechen.nailongpassword

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import android.util.Base64

// Nailong Password 安卓版 v0.1.0
// 本地加密保险库：主密码 PBKDF2-HMAC-SHA256(210k) 派生 AES-256-GCM 密钥，整库加密存 filesDir。
// 无 INTERNET 权限，数据不出手机。
class MainActivity : Activity() {
    data class Entry(var id: String, var title: String, var user: String, var pass: String, var url: String, var note: String)
    private val entries = mutableListOf<Entry>()
    private var key: SecretKeySpec? = null
    private val vaultFile get() = File(filesDir, "vault.enc")
    private val rnd = SecureRandom()
    private lateinit var root: LinearLayout
    private var searchText = ""

    // 苹果设计：炭黑底(与定版图标一致)、系统灰分组、圆角卡片、大标题、44pt+触控
    private val bg = Color.parseColor("#1C1C1E"); private val card = Color.parseColor("#2C2C2E")
    private val gold = Color.parseColor("#D9A441"); private val txt = Color.WHITE
    private val sub = Color.parseColor("#AEAEB2")
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun rounded(c: Int, r: Int = 14) = GradientDrawable().apply { setColor(c); cornerRadius = dp(r).toFloat() }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        window.statusBarColor = bg; window.navigationBarColor = bg
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(bg) }
        setContentView(root); showLock()
    }
    override fun onStop() { super.onStop(); if (key != null) { key = null; entries.clear(); showLock() } }

    private fun title(t: String, s: Float = 28f) = TextView(this).apply {
        text = t; textSize = s; setTextColor(txt); typeface = Typeface.DEFAULT_BOLD }
    private fun field(hint: String, pwd: Boolean = false) = EditText(this).apply {
        this.hint = hint; setHintTextColor(sub); setTextColor(txt); textSize = 16f
        background = rounded(card); setPadding(dp(16), dp(14), dp(16), dp(14)); minHeight = dp(52)
        if (pwd) inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    }
    private fun btn(t: String, primary: Boolean = false, fn: () -> Unit) = Button(this).apply {
        text = t; textSize = 16f; isAllCaps = false; minHeight = dp(52)
        setTextColor(if (primary) Color.BLACK else gold)
        background = rounded(if (primary) gold else card); setOnClickListener { fn() }
    }
    private fun page(): LinearLayout {
        root.removeAllViews()
        val sv = ScrollView(this); val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(28), dp(20), dp(28)) }
        sv.addView(col); root.addView(sv, ViewGroup.LayoutParams(-1, -1)); return col
    }
    private fun gap(col: LinearLayout, h: Int = 14) = col.addView(Space(this), LinearLayout.LayoutParams(-1, dp(h)))
    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()

    // ---------- 加密 ----------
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

    private fun saveVault() {
        val k = key ?: return
        val arr = JSONArray()
        entries.forEach { e -> arr.put(JSONObject().put("id", e.id).put("t", e.title).put("u", e.user)
            .put("p", e.pass).put("url", e.url).put("n", e.note)) }
        val old = if (vaultFile.exists()) JSONObject(vaultFile.readText()) else null
        val salt = old?.getString("salt") ?: b64(ByteArray(16).also { rnd.nextBytes(it) })
        val (iv, data) = enc(k, arr.toString().toByteArray(Charsets.UTF_8))
        val (viv, vdata) = enc(k, "NAILONG-OK".toByteArray())
        vaultFile.writeText(JSONObject().put("v", 1).put("salt", salt)
            .put("viv", b64(viv)).put("verifier", b64(vdata))
            .put("iv", b64(iv)).put("data", b64(data)).toString())
    }
    private fun tryUnlock(pwd: CharArray): Boolean {
        return try {
            val o = JSONObject(vaultFile.readText())
            val k = derive(pwd, unb64(o.getString("salt")))
            if (String(dec(k, unb64(o.getString("viv")), unb64(o.getString("verifier")))) != "NAILONG-OK") return false
            val arr = JSONArray(String(dec(k, unb64(o.getString("iv")), unb64(o.getString("data"))), Charsets.UTF_8))
            entries.clear()
            for (i in 0 until arr.length()) { val e = arr.getJSONObject(i)
                entries.add(Entry(e.optString("id"), e.optString("t"), e.optString("u"),
                    e.optString("p"), e.optString("url"), e.optString("n"))) }
            key = k; true
        } catch (e: Exception) { false }
    }

    // ---------- 界面 ----------
    private fun showLock() {
        val col = page(); val first = !vaultFile.exists()
        col.addView(title("奶龙密码", 34f)); gap(col, 6)
        col.addView(TextView(this).apply { text = "Nailong Password · 本地加密，不联网"
            setTextColor(sub); textSize = 15f }); gap(col, 28)
        val pwd = field(if (first) "设置主密码（至少8位）" else "主密码", true); col.addView(pwd); gap(col)
        var pwd2: EditText? = null
        if (first) { pwd2 = field("再输一次主密码", true); col.addView(pwd2); gap(col) }
        col.addView(btn(if (first) "创建保险库" else "解锁", true) {
            val p = pwd.text.toString()
            if (first) {
                if (p.length < 8) { toast("主密码至少8位"); return@btn }
                if (p != pwd2?.text.toString()) { toast("两次主密码不一致"); return@btn }
                val salt = ByteArray(16).also { rnd.nextBytes(it) }
                // 先写空库文件占位 salt，再 saveVault 复用
                vaultFile.writeText(JSONObject().put("salt", b64(salt)).toString())
                key = derive(p.toCharArray(), salt); entries.clear(); saveVault()
                toast("保险库已创建"); showList()
            } else if (tryUnlock(p.toCharArray())) showList() else toast("主密码不对")
        })
        gap(col, 18)
        col.addView(TextView(this).apply {
            text = "主密码忘了无法找回，数据只存在这台手机里。"
            setTextColor(sub); textSize = 13f })
    }

    private fun showList() {
        val col = page()
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(title("保险库", 30f), LinearLayout.LayoutParams(0, -2, 1f))
        head.addView(btn("锁定") { key = null; entries.clear(); showLock() })
        col.addView(head); gap(col)
        val search = field("搜索标题 / 账号 / 网址").apply { setText(searchText) }
        col.addView(search); gap(col)
        col.addView(btn("搜索") { searchText = search.text.toString().trim(); showList() }); gap(col)
        col.addView(btn("＋ 新增条目", true) { showEdit(null) }); gap(col)
        val shown = entries.filter { searchText.isEmpty() ||
            (it.title + it.user + it.url).contains(searchText, true) }.sortedBy { it.title.lowercase() }
        if (shown.isEmpty()) col.addView(TextView(this).apply {
            text = if (entries.isEmpty()) "还没有条目，点上面新增。" else "没搜到。"
            setTextColor(sub); textSize = 15f })
        shown.forEach { e ->
            val c = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL
                background = rounded(card); setPadding(dp(16), dp(14), dp(16), dp(14))
                setOnClickListener { showEdit(e) } }
            c.addView(TextView(this).apply { text = e.title; textSize = 17f
                setTextColor(txt); typeface = Typeface.DEFAULT_BOLD })
            if (e.user.isNotEmpty()) c.addView(TextView(this).apply { text = e.user
                textSize = 14f; setTextColor(sub) })
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(btn("复制密码") { copyPass(e.pass) }, LinearLayout.LayoutParams(0, -2, 1f))
            row.addView(Space(this), LinearLayout.LayoutParams(dp(10), -2))
            row.addView(btn("复制账号") { copyPlain(e.user) }, LinearLayout.LayoutParams(0, -2, 1f))
            c.addView(row); col.addView(c); gap(col, 10)
        }
    }

    private fun copyPlain(s: String) {
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText("nailong", s)); toast("已复制")
    }
    private fun copyPass(s: String) {
        copyPlain(s); toast("密码已复制，30秒后自动清除")
        Handler(Looper.getMainLooper()).postDelayed({
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            if (cm.primaryClip?.getItemAt(0)?.text?.toString() == s)
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }, 30000)
    }
    private fun genPass(): String {
        val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%^&*-_=+"
        return (1..20).map { chars[rnd.nextInt(chars.length)] }.joinToString("")
    }

    private fun showEdit(e: Entry?) {
        val col = page()
        col.addView(title(if (e == null) "新增条目" else "编辑条目", 28f)); gap(col, 20)
        val t = field("标题（如：GitHub）").apply { setText(e?.title ?: "") }; col.addView(t); gap(col)
        val u = field("账号").apply { setText(e?.user ?: "") }; col.addView(u); gap(col)
        val p = field("密码", true).apply { setText(e?.pass ?: "") }; col.addView(p); gap(col)
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(btn("显示/隐藏") {
            p.inputType = if (p.inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD != 0)
                InputType.TYPE_CLASS_TEXT else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }, LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(Space(this), LinearLayout.LayoutParams(dp(10), -2))
        row.addView(btn("生成强密码") { p.setText(genPass());
            p.inputType = InputType.TYPE_CLASS_TEXT }, LinearLayout.LayoutParams(0, -2, 1f))
        col.addView(row); gap(col)
        val url = field("网址（可选）").apply { setText(e?.url ?: "") }; col.addView(url); gap(col)
        val note = field("备注（可选）").apply { setText(e?.note ?: "") }; col.addView(note); gap(col, 20)
        col.addView(btn("保存", true) {
            if (t.text.isBlank()) { toast("标题不能为空"); return@btn }
            if (e == null) entries.add(Entry(UUID.randomUUID().toString(), t.text.toString().trim(),
                u.text.toString(), p.text.toString(), url.text.toString(), note.text.toString()))
            else { e.title = t.text.toString().trim(); e.user = u.text.toString()
                e.pass = p.text.toString(); e.url = url.text.toString(); e.note = note.text.toString() }
            saveVault(); toast("已保存"); showList()
        }); gap(col)
        col.addView(btn("返回") { showList() })
        if (e != null) { gap(col); col.addView(btn("删除这条") {
            AlertDialog.Builder(this).setTitle("删除「${e.title}」？").setMessage("删了找不回来。")
                .setPositiveButton("删除") { _, _ -> entries.remove(e); saveVault(); showList() }
                .setNegativeButton("取消", null).show()
        }) }
    }
}
