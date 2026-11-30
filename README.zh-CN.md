# kotone

**离线 SPC v2 容器工具包。** 用纯 Python 构建和解析客户端提交给 FairPlay
Streaming（FPS）密钥服务的密钥请求载荷，不依赖任何原生库。

SPC v2 消息由 304 字节固定头和一段 AES-128-CBC 载荷组成；载荷内部是一条 TLLV
流，包含 19 个语义字段和若干随机填充/诱饵块。kotone 既能用一份证书包组装出结构
合法的消息，也能把任意一份外部消息拆开、逐字节说明。

## 特点

- **全链路纯 Python，不碰原生代码。** 容器、TLLV 流、会话密钥块、
  ExtDeviceAuthBlock、OfflineSync、填充布局都在 Python 里实现，唯一的第三方依赖
  是 `cryptography`。
- **纯 Python 的 D 函数。** 会话密钥块由从头实现的 `DASk = D(R2)` 推导；同时内置
  纯 Python AES-128 回退，因此没有 pycryptodome 也能跑。
- **与参考生成器逐字节对齐。** 相同输入下，除 RSA-OAEP 的 `wrappedKey`（盐值按设计
  随机）之外，输出完全一致。
- **自校验。** 生成时若三项自检任一不过就拒绝输出：容器往返、SessionKeyR1 完整性、
  ExtDeviceAuthBlock 解密。
- **可检查。** `kotone inspect` 会打印头字段、各项检查结果和每一个 TLLV 块。

- **GUID 支持。** `kotone guid` 用纯 Python 从 android_id 生成 111 字符设备 GUID
  （F1 = G(android_id)，F4 为 SHA-1 尾部），`kotone parse-guid` 负责拆分或校验。

## 安装

需要 Python 3.10+ 和 `cryptography`。

```
pip install .
# 或开发模式
pip install -e ".[dev]"
```

不安装、在项目根目录直接运行：

```
python -m kotone selftest
```

## 快速开始

需要一份 FPS 证书包（DER：可以是单张叶证书，也可以是多张拼接的证书包）。本项目
不附带任何证书，请自备 `fps_cert.der`。

生成一条消息：

```
kotone generate \
  --cert fps_cert.der \
  --keyuri "skd://example.invalid/p1479599888/c6" \
  --adamid 1479599888 \
  --seed 7 \
  -o out.spc
```

解析一条消息，用配对的私钥或已知的 SPCK 解出载荷：

```
kotone inspect out.spc --cert fps_cert.der --private-key leaf_key.pem
```

用临时自签证书跑自检（不需要任何外部文件）：

```
kotone selftest
```

## 作为库使用

```python
from kotone import SpcRequest, generate, inspect_spc

cert_der = open("fps_cert.der", "rb").read()

request = SpcRequest(
    cert_der=cert_der,
    key_uri="skd://example.invalid/p1479599888/c6",
    adam_id=1479599888,
    now=1_700_000_000,
    seed=7,                      # 确定性构建
)
result = generate(request)
open("out.spc", "wb").write(result.data)
print(result.summary["total_len"], "字节，",
      result.summary["tllv_semantic_blocks"], "个语义块")

parsed = inspect_spc(result.data, expected_cert_der=cert_der, private_key=leaf_key)
for block in parsed["blocks"]:
    if block["is_semantic"]:
        print(block["name"], block["total"])
```

底层各层也可单独调用：`kotone.build_tllv_stream`、`kotone.parse_tllv_stream`、
`kotone.build_spc`、`kotone.parse_spc`、`kotone.dfunc`、
`kotone.build_session_key_r1`、`kotone.build_ext_device_auth_body`、
`kotone.sample_default_layout`。

## GUID 生成

kotone 也能离线复现设备 GUID。GUID 共 111 字符、点分 6 段；F1 由 android_id
推导，F4 是 SHA-1 尾部，其余为常量：

```
kotone guid 4b83c5e60a33f2d6
kotone guid 4b83c5e60a33f2d6 --json
kotone parse-guid "<guid>" --android-id 4b83c5e60a33f2d6
```

```python
from kotone import build_guid, parse_guid, verify_guid

guid = build_guid("4b83c5e60a33f2d6")          # 111 字符 GUID
segments = parse_guid(guid)                    # F1..F6 与各段长度
check = verify_guid(guid, "4b83c5e60a33f2d6")  # 重算 F1 与 F4
```

android_id 按原样使用，十六进制大小写敏感（大小写得到不同摘要）。F2 默认是
`00000000000000`；已验证设备上的实测值为 `97cccc9966e22c`，以 `OBSERVED_F2`
保留，需要时用 `--f2` 传入。F3 通常为全 0，可用 `--conf2` 覆盖。服务端只校验这两段
的长度（14 字符），所以 `f2` / `conf2` 接受任意 14 个可打印 ASCII 字符（点号除外），
不要求十六进制。

## 确定性

固定 `seed` 后，由种子控制的字段——`dataIV`、movieId、R2、SessionKeyR1、
ExtDeviceAuthBlock、填充布局以及整段载荷——都逐字节复现。唯一的例外是 256 字节的
RSA-OAEP `wrappedKey`：OAEP 每次都取新的随机盐，所以两次运行的这 256 字节不同，而
载荷保持一致。这是设计使然，不是 bug。

## 验证状态

测试套件与自检能证明的部分：

- **容器往返。** 构建后再解析能取回完全一致的载荷；`wrappedKey` 翻一位会被 OAEP
  拒绝；长度守恒成立（`total = 304 + payloadLen`，`payloadLen % 16 == 0`）。
- **D(R2)。** 纯 Python 的 D 函数与已恢复的 `(R2, DASk)` 数据对一致，代表性样本已写入
  `tests/test_session_key.py`；纯 Python AES-128 分组加密以 FIPS-197 测试向量校验。
- **与参考实现等价。** 在证书、keyUri、adamId、时间戳和种子都相同时，本包与原生成器
  产出的 `dataIV`、`certHash`、`payload` 和 TLLV 流完全一致。
- **字段层。** ExtDeviceAuthBlock 加解密往返自洽，换一张证书即校验失败；OfflineSync
  为 `version=0` 加 36 字节；填充采样器满足对齐不变式。

**已通过实机验证：**

- **已生成的消息被真实设备接受。** 为 adamId 6833400794 生成的那份 SPC 已从真实设备
  提交并验证成功（用户实测，2026-12-01）。这一组参数下「服务端是否受理」的空白已补齐。

**仍未证明：**

- 其他输入（不同证书、不同 keyUri 形态或不同客户端构建）的受理情况仍未验证。

自行运行测试：

```
python -m unittest discover -s tests -v
```

## 目录结构

```
kotone/
  kotone/
    container.py     SPC v2 头 + AES-128-CBC 载荷
    tllv.py          明文 TLLV 流
    session_key.py   D(R2)、SessionKeyR1、纯 Python AES 回退
    fields.py        ExtDeviceAuthBlock、OfflineSync、填充布局
    movieid.py       KDGenMovieId PRNG
    guid.py          GUID 组装与解析
    _guid_f1.py      生成的 F1 = G(android_id) 摘要
    generator.py     SpcRequest / generate / inspect_spc
    cli.py           命令行入口
  tests/             unittest 回归套件
  docs/FORMAT.md     二进制格式参考
  examples/          可直接运行的示例
  pyproject.toml
  LICENSE
  CHANGELOG.md
```

## 使用边界

本工具只处理你提供的数据（证书包和你自己的输入）。你是否可以提交 SPC 消息、提交给
哪个服务，取决于你所在地区的法律以及该服务的相关条款——这部分由你负责。

## 许可

MIT —— 见 [LICENSE](LICENSE)。
