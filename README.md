# SQLBlind_Tools

从 PCAP/PCAPNG 或 access 日志中提取 SQL 注入流量，并**自动还原盲注结果**的通用工具。

面向流量分析 / 应急响应 / CTF 取证：输入抓包/日志，输出盲注实际抽到的字符串。

## 当前能力

- HTTP GET / POST（含 `application/x-www-form-urlencoded`）
- Apache/Nginx/werkzeug access 日志（按状态码/响应长度做布尔判定）
- access 日志**按请求时间戳做时间盲注判定**：`200 -` 这类不记录长度的日志也能还原（取同 IP 相邻两条请求的时间差）
- tshark 十六进制 body、gzip 响应体自动解码
- gopher 包裹的内层 HTTP 请求还原（含多层 URL 编码）
- 布尔盲注：响应长度 / 正文指纹 / 状态码二元聚类 + 极性自动校正
- 时间盲注：`sleep` / `benchmark` / `pg_sleep` / `waitfor delay` 等时延判定，按载荷声明的延时值定阈值；秒级时间戳下用二分探针的走向纠错
- 探针识别：`length`、`ascii/ord(substr/mid)`（含 `FROM n FOR 1`）、字符等值、`IN`、`least()/greatest()` 区间等价、`!=`/`<>` 确认探针
- 全假位置自动截断、非 ASCII `ord` 字节以 `\xHH` 标记
- 无判定信号的目标自动跳过并提示（状态码/长度/正文/时延全一致时不再硬猜）
- 常见文件头识别（PNG/JPEG/GIF/ZIP/RAR/7z/PDF/GZIP/BMP/WEBP…），可从 hex 载荷内提取 flag，并 `--export-bin` 落盘
- 自定义正则补充提取，flag 容器支持 `flag{}` / `DASCTF[]` / `ctfplus{}` 等带前后缀的写法


## 依赖

- Python 3.10+
- 系统已安装并可调用 `tshark`（Wireshark 自带）
- 可选：`pip install pyshark`（`--engine pyshark`）

## 用法

```bash
python sqlblind_tools.py -f demo/Sqlmap_Boolean.pcapng
python sqlblind_tools.py -f demo/Sqlmap_Time.pcapng
python sqlblind_tools.py -f demo/vnctf_2024_sqlshark.pcap
python sqlblind_tools.py -f demo/time_access.log --top 10
python sqlblind_tools.py -f access.log --top 10
python sqlblind_tools.py -f capture.pcapng -o requests.txt --json out.json
python sqlblind_tools.py -f capture.pcapng --export-bin ./out_bin --sample-limit 0
```

`demo/time_access.log` 是一份 PostgreSQL 时间盲注（`PG_SLEEP`）的 Flask/werkzeug 访问日志，全部记录都是 `200 -`、没有响应长度，只能靠时间戳判定——用来验证 access 日志的时间盲注还原。

```text
optional arguments:
  -f FILE, --file FILE   PCAP/PCAPNG 或 access 日志路径
  -r REGEXP, --regexp    自定义正则从归一化请求提取
  -o OUTPUT, --output    导出归一化 HTTP 请求
  --json JSON            导出分析结果 JSON
  --export-bin DIR       导出识别到的二进制文件
  --top N                展示前 N 个目标（默认 5）
  --engine {tshark,pyshark}
  --sample-limit N       终端请求样本数（大流量可设 0）
```

## 架构

```text
sqlblind_tools.py          CLI 入口
sqlblind/
  capture.py               tshark/pyshark/access-log 抽取
  decode.py                URL/hex/gzip/gopher/form 解码
  magic.py                 文件头识别 / hex 载荷内 flag 提取
  probe.py                 SQL 探针规范化与提取
  signal.py                真值聚类与极性推断
  solver.py                约束求解与字符串还原
  report.py                终端 / JSON / 二进制导出
  pipeline.py              编排
```

## 说明

- 工具先归一化请求再识别探针，因此 POST body、hex body、gopher 内嵌请求会一并处理。
- 真/假响应极性通过聚类 + 双极性试解按还原质量选择，**不假设“更长=真”**。
- 时间盲注优先用载荷自己声明的延时（`pg_sleep(1)` → 1s）当阈值，不靠猜；access 日志取同 IP 相邻两条请求的时间差。
- access 日志的时间戳通常只有秒级精度，快请求可能因跨秒被多算 1 秒。此时以二分探针序列为准（`>N` 探针的下一个中值比当前大 ⇒ 该探针为真），再用 `!=`/`=` 确认探针定值。
- 日志/抓包丢了某几行探针时，幸存探针无法拼出二分，而缺失请求的 `sleep` 还会串到下一条记录的时间差上造成“假真”。此时直接采用 `!=` 确认探针里的值——那是客户端自己二分得到的字符。
- access 日志只记 `200 -`（无长度）且探针是普通布尔比较时，日志本身不含任何真假信息，工具会跳过该目标并提示，而不是输出乱码。
- 若内置规则无法覆盖，可用 `-r` 自定义正则补充。
