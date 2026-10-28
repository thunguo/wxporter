# wxporter

wxporter 是一个在本机运行的 macOS 微信聊天记录导出工具，可选择联系人或群，将消息导出为 JSONL 并尝试导出本地媒体。它通过离线数据库快照和临时微信副本获取密钥，提供会话列表、选择和导出校验。

## 使用流程

### 1. 确认前提条件

- Apple Silicon M 系列 Mac，macOS，以及安装在 `/Applications/WeChat.app` 的微信；已实测微信 **4.1.15.55**，其他版本尚未验证，取钥和数据格式可能不兼容。
- 微信账号已在本机登录过，且本机有需要导出的聊天记录和媒体；工具只能读取本地存在的数据。
- 为运行命令的终端应用开启「系统设置 → 隐私与安全性 → 完全磁盘访问权限」，随后重新打开终端。
- 准备足够空间保存数据库快照和导出文件。快照、密钥和导出内容均包含敏感信息，应保存在私有本地目录，避免上传或放入版本控制。

### 2. 安装依赖和下载项目

安装 [Homebrew](https://brew.sh/) 和 Apple 命令行开发工具，然后安装依赖并下载项目：

```bash
xcode-select --install
brew install sqlcipher zstd openssl@3 ffmpeg
git clone https://github.com/thunguo/wxporter.git
cd wxporter
/usr/bin/python3 wxexport.py doctor
```

如果命令行开发工具已经安装，`xcode-select --install` 会提示已安装。工具使用系统 Python 3、LLDB 和签名工具；如果动态库不在 Homebrew 标准位置，可分别设置 `WX_SQLCIPHER_LIBRARY`、`WX_ZSTD_LIBRARY` 和 `WX_LIBCRYPTO` 为对应库文件路径。`doctor` 检查环境和账号发现，不能保证取钥或所有媒体解析成功。

### 3. 导出聊天记录

手机微信按照 「我」->「设置」->「聊天记录管理」->「导入与导出」 把手机聊天记录同步到mac，然后正常退出微信，之后执行：

```bash
mkdir -p "$HOME/wxporter-private"
chmod 700 "$HOME/wxporter-private"
/usr/bin/python3 wxexport.py run \
  --state-dir "$HOME/wxporter-private/run-01" \
  --output "$HOME/wxporter-private/chat-history-01"
```

程序依次创建数据库快照、启动临时微信副本取钥并验证，然后列出已识别的会话。按提示输入序号，例如 `1,3-5`，或输入 `all` 选择全部已识别会话；必要时在手机上确认登录，等待导出和校验完成。状态目录和导出目录必须是不存在的新目录，父目录须已存在。

`run` 默认尝试导出本地媒体；不需要媒体可添加 `--no-media`。若本机有多个账号，添加 `--account-root /path/to/account`，指定包含 `db_storage` 的账号目录。

取钥使用独立签名的临时微信副本，可能改变账号登录状态、缓存或数据库；取钥期间不要使用副本聊天。工具不会主动修改原版微信签名，也无需关闭 SIP；结束后可从 `/Applications/WeChat.app` 重新打开原版微信。若提示临时副本清理未完成，保留状态目录，正常退出残留副本后执行：

```bash
/usr/bin/python3 wxexport.py keys recover \
  --state-dir "$HOME/wxporter-private/run-01/key_capture"
```

### 4. 查看与校验结果

输出目录结构如下；每行 JSONL 对应一条来源记录，附件路径相对于该会话目录：

```text
chat-history-01/
  report.json
  <会话ID>/
    history.jsonl
    assets/
      ...
```

`run` 导出后自动校验，也可再次运行：

```bash
/usr/bin/python3 wxexport.py verify "$HOME/wxporter-private/chat-history-01"
```

校验检查记录数量、来源 ID、附件路径和哈希，以及可用时的视频格式；它不能证明所有微信消息和媒体均已覆盖，也不能保证媒体与消息的关联完全正确。请查看 `report.json` 和消息处理状态：本项目仍是实验版，仅识别部分消息库；部分图片只有缩略图或首帧，语音保留原始 SILK，表情、引用和合并转发等未完整还原。数据库快照与实时本地媒体也不保证处于同一时刻。退出码 `0` 表示完成，`3` 表示部分完成或存在覆盖缺口，`2` 表示错误或校验失败，`130` 表示中断；中断的导出会保留 `INCOMPLETE` 标记。

### 5. 复用快照和密钥

再次导出同一快照时，可不重新取钥。以下路径对应上面的一键流程；输入的序号以本次显示的列表为准：

```bash
/usr/bin/python3 wxexport.py \
  --snapshot "$HOME/wxporter-private/run-01/snapshot/db_storage" \
  --key-file "$HOME/wxporter-private/run-01/key_capture/keys.json" \
  choose --include-media --output "$HOME/wxporter-private/chat-history-02"
```

如需列出会话而不导出，将子命令换成 `list`；更多参数可运行 `/usr/bin/python3 wxexport.py --help` 和 `/usr/bin/python3 wxexport.py <命令> --help` 查看。导出媒体时仍会读取当前本地微信媒体目录；快照和密钥是私人文件，不应分享。
