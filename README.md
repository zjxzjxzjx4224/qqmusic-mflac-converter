# mflac_to_mp3 使用说明

`mflac_to_mp3.py` 是一个**单文件**本地转换脚本：把一个有权利处理的本地 `.mflac` 文件，用内嵌的开源 QMC 解密核心还原成临时 FLAC，再调用你指定的 FFmpeg 绝对路径编码为独立的 `.mp3`。每次运行只处理一个输入文件，不联网。

## 1. 依赖

| 依赖     | 要求           | 说明                                                                                                                                                    |
| ------ | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Python | **3.10 或更高** | 只用标准库，**不需要 `pip install` 任何 Python 包**。                                                                                                              |
| FFmpeg | 请修改为已有的绝对路径  | 请将脚本顶部的 `FFMPEG_PATH`修改为你的FFpeg的绝对路径。脚本把它写死为常量 `FFMPEG_PATH`，所有转码都通过该绝对路径启动，不依赖 PATH。请使用 FFMpeg 的 full_build 版本，因为需要 `libmp3lame` 编码器，不要换成没有该编码器的精简版。 |

解密库已内嵌在脚本中，不需要安装 `qmdec`、`pycryptodome`、`mutagen` 或其他包。解密核心参考并改写了开源项目 [mzj3920/qqmusic-decrypt](https://github.com/mzj3920/qqmusic-decrypt) 的纯 Python 实现（以及 [dylan121322/qqmusic-decrypt](https://github.com/dylan121322/qqmusic-decrypt)、qmdec/unlock-music 的算法说明），脚本按 `AGPL-3.0-or-later` 许可提供。

脚本不调用 QQ 音乐接口，不读取登录凭据/cookie/进程内存，也不包含绕过登录、鉴权、会员权限或 DRM 的代码。只处理你自己有权处理的本地文件。

## 2. 快速开始（PowerShell，对绝大多数.mflac文件适用）

在本机，把下面例子中的输入文件换成你的 `.mflac`：

```powershell
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' 'your_path_to_xxx.mflac'
```

默认行为：

- 在同目录生成**同名**的 `xxx.mp3`，**原 `.mflac` 不修改**。
- 中间 FLAC 放在输出目录下的隐藏临时目录 `.mflac_to_mp3_<随机串>`，转码完成或失败后都会自动删除；临时 MP3 也在成功后原子替换为最终文件，失败时不会留下半成品。
- 默认 MP3 码率 `320k`（libmp3lame）；输出文件已存在时默认拒绝覆盖，确认要覆盖请加 `--force`。
- 默认在同目录写入 `mflac_to_mp3.log`；想写到别处用 `--log`。

常用参数：

```powershell
# 指定输出路径与 192k 码率
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' `
  'your_path_to_xxx.mflac' -o 'your_path_to_xxx.mp3' --bitrate 192k

# 手动提供 ekey（推荐从文件读取，见下一节）
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' `
  'your_path_to_某首无内嵌密钥xxx.mflac' --ekey-file 'your_path_to_song.ekey.txt' -o 'Dyour_path_to_xxx.mp3'

# 覆盖已有输出
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_xxxmp3.py' 'your_path_to_xxx.mflac' --force

# 查看完整帮助
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' --help
```

| 参数                | 作用                                              |
| ----------------- | ----------------------------------------------- |
| `input`（唯一位置参数）   | 单个 `.mflac` 文件的路径；传目录会报错。扩展名不区分大小写。             |
| `-o` / `--output` | 输出 `.mp3` 路径；默认输入同目录同名 `.mp3`，扩展名必须是 `.mp3`。    |
| `--bitrate`       | `32k` 到 `320k`，默认 `320k`。                       |
| `--ekey`          | 直接在命令行给出 Base64 ekey 文本。                        |
| `--ekey-file`     | 从 UTF-8 文本文件读取 ekey（整份文件只放一个 ekey，可带首尾空白或 BOM）。 |
| `--force`         | 允许覆盖已存在的输出 MP3。                                 |
| `--log`           | 日志路径；默认输入文件同目录的 `mflac_to_mp3.log`。             |

## 3. ekey 是什么、从哪里来

 ekey 是 QMC2 加密音频需要的密钥文本（Base64 字符串，可能是 `QQMusic EncV2,Key:` 的双层 TEA 包装）。脚本对它有如下合法来源和边界：

1. **文件尾部自带的 ekey（首选，脚本自动读取，绝大多数.mflac均自带）**
   
   - 旧式 PC `.mflac` 的 `PC V1 Legacy` 尾部会把 ekey 放在加密音频之后（本目录这 5 个文件都是这种，尾部 1013 字节是 ekey 块）。脚本直接从你打开的本地文件读取，不需要账号、网络或手动输入。
   - `QTag` 格式的内嵌 ekey 也能自动识别。
   - 不加 `--ekey*` 参数时就使用这个来源。

2. **你自己已经合法取得的 ekey（手动提供）**
   
   - 例如你从自己的授权导出记录、自己使用的合规工具输出，或你本人已登录并获授权的官方接口返回中保存下来的 ekey 文本。
   - 只需要那段 Base64 ekey 文本本身，不要把 `ekey=` 字段名、JSON 引号或说明文字一起放进文件。

3. **没有内嵌 ekey 的新式 `PC MusicEx` / `STag` 文件**
   
   - 文件尾部只有歌曲元数据，没有密钥。若你有权处理且通过上述合法途径另外取得了该歌曲对应的 ekey，可用手动方式传入。
   - **脚本本身不会、也不会尝试替你登录 QQ 音乐、调用接口取密钥、读取账号凭据或绕过鉴权。** 没有合法 ekey 时，这类文件会明确报“没有内嵌 ekey”而失败，这是预期行为。

> ekey 属于解密的秘密材料，请不要发给不信任的人，也不要把真实 ekey 提交到公开仓库或聊天记录。脚本不会打印或把 ekey 写入日志。

### 怎么传入

三个手动方式任选其一，**优先级：`--ekey` > `--ekey-file` > 环境变量 `MFLAC_EKEY` > 文件内嵌 ekey**。只要手动提供了 ekey，就会优先用它；如果手动 ekey 不对，不会偷偷回退到内嵌 ekey。手动传入的文本需要是脚本支持的 Base64 ekey（EncV2/EncV1 包装格式），不是裸的 512 字节主密钥。

**方式 A：`--ekey-file`（推荐）**——先建一个只放 ekey 的 UTF-8 文本文件，例如 `D:\music_keys\song.ekey.txt`，内容只有一行 `你的Base64ekey`，然后：

```powershell
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' 'your_path_to_xxx.mflac' --ekey-file 'D:\music_keys\song.ekey.txt'
```

**方式 B：环境变量 `MFLAC_EKEY`（适合不想把密钥写进命令行历史）**——在同一个 PowerShell 会话里：

```powershell
$env:MFLAC_EKEY = (Get-Content -LiteralPath 'D:\music_keys\song.ekey.txt' -Raw -Encoding UTF8).Trim()
try {
    & 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' 'your_path_to_xxx.mflac'
} finally {
    Remove-Item Env:MFLAC_EKEY -ErrorAction SilentlyContinue
}
```

**方式 C：`--ekey` 直接传字符串**：

```powershell
& 'your_path_to_python.exe' -X utf8 'your_path_to_mflac_to_mp3.py' 'your_path_to_xxx.mflac' --ekey '你的Base64ekey'
```

注意：`--ekey` 明文可能留在 Shell 历史、终端输出或进程命令行里，实际使用更推荐 `--ekey-file` 或环境变量。`--ekey` 与 `--ekey-file` 互斥。空 ekey、找不到的 ekey 文件、错误/不属于该歌曲的 ekey 都会使解密失败并记录原因。

## 4. 失败记录

每个文件单独运行，成功与失败都会追加到日志（默认 `输入文件同目录\mflac_to_mp3.log`），同时错误也会输出到 stderr。日志是 UTF-8，制表符分隔：

```
时间    状态    文件名    详情/原因
```

- 解密失败：stderr 打印 `[解密失败] 文件名：错误原因`，日志状态列为 `解密失败`，详情列写原因（例如 ekey 解包失败、解密后不是 FLAC、文件尾部损坏等）。不会留下输出 MP3 或临时 FLAC。
- FFmpeg 转码失败：状态列为 `转码失败`，记录 FFmpeg 退出码和错误摘要；同样不留半成品。
- 参数/输出已存在等问题：状态列为 `未转换`，记录文件名和原因。

查看日志：

```powershell
Get-Content -LiteralPath 'your_path_to_mflac_to_mp3.log' -Encoding UTF8
```

> 说明：FFmpeg 命令故意不加 `-xerror`。这些由 QQ 音乐客户端生成的 FLAC 在最后一个合法音频帧后带有少量非音频尾字节，FFmpeg 会打印 `invalid sync code` 但仍完整解码并返回退出码 0。实测 5 个文件解码后 PCM 的 MD5 均与 FLAC `STREAMINFO` 中记录的 MD5 完全一致；脚本以 FFmpeg 退出码、输出大小和 MP3 文件头判断转码是否成功。若确实转码失败，退出码会非零并进入 `转码失败` 日志。 
