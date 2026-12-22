package io.github.jinzechen.nailongpassword

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

// 授权常开通道：用户在 MCP 页亲手开「授权 Muse 调用」后，前台服务常驻拉起 MCP，
// 关 App / 锁库 / 开机后仍可调用（只给元数据，取密码明文恒拒）。关授权才停。
// token+端口读 App 私有目录 mcp-auth.json（授权开时由 MainActivity 写入，关授权即删）。
class McpService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        if (!prefs.getBoolean("mcp_auth", false)) { stopSelf(); return START_NOT_STICKY }
        val expiry = prefs.getLong("mcp_auth_expiry", 0L)
        if (expiry != 0L && System.currentTimeMillis() > expiry) {
            prefs.edit().putBoolean("mcp_auth", false).apply()
            try { File(filesDir, "mcp-auth.json").delete() } catch (e: Exception) {}
            stopSelf(); return START_NOT_STICKY
        }
        if (expiry != 0L) {
            Thread {
                while (System.currentTimeMillis() < expiry) Thread.sleep(30000)
                prefs.edit().putBoolean("mcp_auth", false).apply()
                try { File(filesDir, "mcp-auth.json").delete() } catch (e: Exception) {}
                stopSelf()
            }.apply { isDaemon = true }.start()
        }
        val authFile = File(filesDir, "mcp-auth.json")
        if (!authFile.exists()) { stopSelf(); return START_NOT_STICKY }
        val o = try { JSONObject(authFile.readText()) } catch (e: Exception) { stopSelf(); return START_NOT_STICKY }
        val token = o.optString("token"); val port = o.optInt("port", 18765)
        if (token.isEmpty()) { stopSelf(); return START_NOT_STICKY }

        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("mcp", "MCP 授权通道", NotificationManager.IMPORTANCE_LOW))
        val notif = Notification.Builder(this, "mcp")
            .setContentTitle("奶龙密码 MCP 已授权")
            .setContentText("奶龙可调用只读元数据，取密码明文恒拒")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 29)
            startForeground(1, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        else startForeground(1, notif)

        if (server?.running != true) {
            val srv = McpServer({ readMeta() }, { len -> gen(len) })
            if (srv.start(port, token)) { server = srv; try { authFile.writeText(JSONObject().put("port", srv.port).put("token", token).toString()) } catch (e: Exception) {} } else { stopSelf(); return START_NOT_STICKY }
        }
        return START_STICKY
    }

    private fun readMeta(): List<McpEntryMeta> {
        val f = File(filesDir, "mcp-meta.json")
        if (!f.exists()) return emptyList()
        return try {
            val arr = JSONArray(f.readText())
            (0 until arr.length()).map {
                val e = arr.getJSONObject(it)
                McpEntryMeta(e.optString("title"), e.optString("cat"), e.optLong("updated"), e.optBoolean("fav"))
            }
        } catch (e: Exception) { emptyList() }
    }

    private fun gen(len: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#\$%^&*"
        val r = SecureRandom()
        return (1..len.coerceIn(8, 56)).map { chars[r.nextInt(chars.length)] }.joinToString("")
    }

    override fun onDestroy() {
        server?.stop(); server = null
        super.onDestroy()
    }

    companion object {
        @Volatile var server: McpServer? = null
        fun start(ctx: Context) {
            val i = Intent(ctx, McpService::class.java)
            try {
                if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
            } catch (e: Exception) { }
        }
        fun stop(ctx: Context) {
            try { ctx.stopService(Intent(ctx, McpService::class.java)) } catch (e: Exception) { }
            server?.stop(); server = null
        }
    }
}

class McpBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED &&
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                .getBoolean("mcp_auth", false)) {
            McpService.start(context)
        }
    }
}
