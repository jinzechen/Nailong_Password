package io.github.jinzechen.nailongpassword

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

// 安卓端 MCP 服务（v0.2.3）：默认关，用户在设置里亲手开才启动。
// 只绑 127.0.0.1 本机端口，随机 token 鉴权；工具只给元数据
// （标题/分类/更新时间），get_entry_value / reveal 恒拒，绝不返回密码明文。
// 锁库或关 App 自动停。本文件不依赖 Android API，可在 JVM 上用假数据实测。
data class McpEntryMeta(val title: String, val cat: String, val updated: Long, val fav: Boolean)

class McpServer(
    private val metaProvider: () -> List<McpEntryMeta>,
    private val genPassword: (Int) -> String
) {
    @Volatile var running = false; private set
    var port = 0; private set
    var token = ""; private set
    val callCount = AtomicInteger(0)
    @Volatile var lastTool = "—"; private set
    private var socket: ServerSocket? = null
    private val rnd = SecureRandom()

    fun start(preferredPort: Int = 18765, fixedToken: String = ""): Boolean {
        if (running) return true
        token = fixedToken.ifEmpty { ByteArray(16).also { rnd.nextBytes(it) }.joinToString("") { "%02x".format(it) } }
        for (p in preferredPort until preferredPort + 20) {
            try {
                socket = ServerSocket(p, 8, InetAddress.getByName("127.0.0.1"))
                port = p; break
            } catch (e: Exception) { socket = null }
        }
        val ss = socket ?: return false
        running = true
        thread(isDaemon = true, name = "nailong-mcp") {
            while (running) {
                try { val c = ss.accept(); thread(isDaemon = true) { try { handle(c) } catch (e: Exception) { e.printStackTrace() } } }
                catch (e: Exception) { if (running) Thread.sleep(50) }
            }
        }
        return true
    }

    fun stop() {
        running = false
        try { socket?.close() } catch (e: Exception) {}
        socket = null; token = ""; port = 0
    }

    private fun handle(c: Socket) {
        c.use { s ->
            s.soTimeout = 10000
            val reader = BufferedReader(InputStreamReader(s.getInputStream(), "UTF-8"))
            val requestLine = reader.readLine() ?: return
            var contentLength = 0; var auth = ""
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                val lower = line.lowercase()
                if (lower.startsWith("content-length:")) contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                if (lower.startsWith("authorization:")) auth = line.substringAfter(':').trim()
                if (lower.startsWith("x-mcp-token:")) auth = "Bearer " + line.substringAfter(':').trim()
            }
            val body = CharArray(contentLength.coerceIn(0, 65536))
            var read = 0
            while (read < body.size) {
                val n = reader.read(body, read, body.size - read)
                if (n < 0) break; read += n
            }
            val out = s.getOutputStream()
            fun respond(code: Int, json: String) {
                val bytes = json.toByteArray(Charsets.UTF_8)
                out.write("HTTP/1.1 $code\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray())
                out.write(bytes); out.flush()
            }
            if (!requestLine.startsWith("POST")) { respond(405, """{"error":"POST /mcp only"}"""); return }
            val given = auth.removePrefix("Bearer ").trim()
            val ok = token.isNotEmpty() && MessageDigest.isEqual(given.toByteArray(), token.toByteArray())
            if (!ok) { respond(401, """{"error":"unauthorized: bad or missing token"}"""); return }
            respond(200, dispatch(String(body, 0, read)))
        }
    }

    // ---- JSON-RPC / MCP ----
    fun dispatch(req: String): String {
        val id = extractRaw(req, "id") ?: "null"
        val method = extractString(req, "method") ?: ""
        fun result(json: String) = """{"jsonrpc":"2.0","id":$id,"result":$json}"""
        fun error(code: Int, msg: String) =
            """{"jsonrpc":"2.0","id":$id,"error":{"code":$code,"message":${q(msg)}}}"""
        return when (method) {
            "initialize" -> result(
                """{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"nailong-password-android","version":"0.2.3"}}""")
            "notifications/initialized", "ping" -> result("{}")
            "tools/list" -> result("""{"tools":[$TOOLS]}""")
            "tools/call" -> {
                val name = extractString(req, "name") ?: ""
                callCount.incrementAndGet(); lastTool = name
                callTool(name, req, ::result, ::error)
            }
            else -> error(-32601, "method not found: $method")
        }
    }

    private fun callTool(name: String, req: String,
                         result: (String) -> String, error: (Int, String) -> String): String {
        fun text(t: String) = result("""{"content":[{"type":"text","text":${q(t)}}],"isError":false}""")
        return when (name) {
            "health" -> text("""{"status":"healthy","server":"nailong-password-android","version":"0.2.3","entries":${metaProvider().size}}""")
            "list_entries" -> text(metaJson(metaProvider()))
            "search_metadata" -> {
                val query = (extractString(req, "query") ?: "").lowercase()
                text(metaJson(metaProvider().filter {
                    query.isEmpty() || it.title.lowercase().contains(query) || it.cat.lowercase().contains(query) }))
            }
            "generate_password" -> {
                val len = (extractRaw(req, "length")?.toIntOrNull() ?: 20).coerceIn(8, 56)
                text(genPassword(len))
            }
            // 明文出值面恒拒，和电脑版连接器同一规矩
            "get_entry_value", "reveal", "fetch", "copy_to_clipboard", "generate_totp", "autotype" ->
                error(-32001, "reveal_refused_by_connector: 奶龙密码 MCP 只给元数据，绝不返回密码明文")
            else -> error(-32602, "unknown tool: $name")
        }
    }

    private fun metaJson(list: List<McpEntryMeta>): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.CHINA)
        return list.joinToString(",", "[", "]") {
            """{"title":${q(it.title)},"category":${q(it.cat)},"favorite":${it.fav},"updated":${q(fmt.format(Date(it.updated)))}}"""
        }
    }

    companion object {
        private const val TOOLS =
            """{"name":"health","description":"服务健康与条目数","inputSchema":{"type":"object","properties":{}}},""" +
            """{"name":"list_entries","description":"列出条目元数据（标题/分类/更新时间，不含密码）","inputSchema":{"type":"object","properties":{}}},""" +
            """{"name":"search_metadata","description":"按标题/分类搜元数据（不含密码）","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},""" +
            """{"name":"generate_password","description":"生成强密码","inputSchema":{"type":"object","properties":{"length":{"type":"integer"}}}},""" +
            """{"name":"get_entry_value","description":"恒拒：绝不返回密码明文","inputSchema":{"type":"object","properties":{}}}"""

        fun q(s: String): String {
            val sb = StringBuilder("\"")
            for (ch in s) when (ch) {
                '"' -> sb.append("\\\""); '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n"); '\r' -> sb.append("\\r"); '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) sb.append("\\u%04x".format(ch.code)) else sb.append(ch)
            }
            return sb.append('"').toString()
        }

        // 极简 JSON 取值（请求是我们自己文档约定的形态，不引第三方库）
        fun extractString(json: String, key: String): String? {
            val m = Regex("\"" + Regex.escape(key) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").find(json) ?: return null
            return m.groupValues[1]
                .replace("\\\"", "\"").replace("\\\\", "\\")
                .replace("\\n", "\n").replace("\\/", "/")
        }
        fun extractRaw(json: String, key: String): String? =
            Regex("\"" + Regex.escape(key) + "\"\\s*:\\s*(-?\\d+)").find(json)?.groupValues?.get(1)
    }
}
