# 安卓端 MCP（奶龙密码 v0.2.1 起）

安卓 App 内置 MCP 服务，位置：**主页面「生成器」旁的 MCP 按钮**（设置里也保留入口）。

## 安全模型

- **默认关闭**，用户亲手打开开关才启动；锁库或关 App 自动停。
- 只绑 `127.0.0.1` 本机端口（默认 18765，被占自动顺延），外网连不进来。
  因此 App 新增了 `INTERNET` 权限——仅用于开本地 socket，不外发任何数据。
- 每次启动生成随机 token（32 位十六进制），页面上显示，关掉即失效。
  请求必须带 `Authorization: Bearer <token>`（或 `X-MCP-Token: <token>`），
  错 token 返回 401。
- 工具只给**元数据**：`health`、`list_entries`（标题/分类/收藏/更新时间）、
  `search_metadata`、`generate_password`。
  `get_entry_value` / `reveal` 等出值工具恒拒
  `reveal_refused_by_connector`，**绝不返回密码明文**。
- 调用时保险库须保持解锁（切后台自动锁会停服务）。

## 协议

HTTP `POST /mcp`，JSON-RPC 2.0，方法：`initialize`、`ping`、
`tools/list`、`tools/call`。

```bash
curl -s http://127.0.0.1:18765/mcp \
  -H "Authorization: Bearer <页面上显示的token>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_entries","arguments":{}}}'
```

## Muse 怎么调用（经 root 桥转发）

手机端服务只绑本机，Muse 这边经 root 桥在手机上执行 curl 即可
（token 由用户在 MCP 页亲手开后读出告知，或用户复制后提供；token 不入记忆/文档）：

```bash
# 经香港中继 + root 桥，在手机本机调用（只读元数据）
~/workspace/museclash-kernel/ali-ssh.sh \
  "/usr/local/bin/root-bridge-admin.py 'curl -s http://127.0.0.1:18765/mcp \
    -H \"Authorization: Bearer <token>\" \
    -d \"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"method\\\":\\\"tools/call\\\",\\\"params\\\":{\\\"name\\\":\\\"health\\\",\\\"arguments\\\":{}}}\"'"
```

用户没开开关时端口无监听，调用会连接失败——等用户亲手开开关并给出 token 再调，
不要替用户开、不要猜 token。

## 实测记录（v0.2.1）

- JVM 假数据实测 `dispatch`：initialize / tools/list / health /
  list_entries / search_metadata / generate_password 正常，
  `get_entry_value` 返回 `reveal_refused_by_connector` 恒拒。
- 真机 socket 调用等用户亲手开开关后验（装机回读 versionCode=3 / 0.2.1，
  保留原保险库数据）。

## 授权 Muse 调用（v0.2.3，默认关）

MCP 页「授权 Muse 调用（常驻）」开关，用户亲手开才生效。开后：
- token 用 AndroidKeyStore 密钥加密持久化，重启不变；页面可重置，旧 token 立刻失效。
- MCP 常驻，锁库/切后台不停（锁库时条目为空，只回健康/空元数据）；关授权即停。
- App 把端口+token 写入私有目录 `mcp-auth.json`，供本机 root 桥读取后在本机调用；关授权即删该文件。
- 风险：拿到 root 的程序能读授权文件并调用 MCP。工具只给元数据（标题/分类/更新时间），`get_entry_value` 恒拒，绝不返回密码明文。token 不外发、不入聊天/记忆/文档。
- 常驻实现：前台服务（通知栏可见）+ 开机自启拉起；关 App、锁库后仍可调用，元数据来自 App 私有目录缓存（标题/分类/更新时间，无密码）。关授权才停并删授权文件。

## 两种 Token 与授权请求

- 临时授权：随机 Token，每次启动变，关掉即失效（MCP 页第一个开关）。
- 长期授权：固定 Token，加密持久化、可重置/吊销，页面只显示尾号三位；常开通道，默认长期，可选时限 1 小时/1 天/7 天，到期自动关通道删授权文件。
- 其他软件添加本 MCP 时，可发 Intent `io.github.jinzechen.nailongpassword.MCP_AUTH_REQUEST`（extra `requester` 为请求方名称）索取授权；App 弹窗显示请求方，用户选临时授权 / 长期授权 / 拒绝。
