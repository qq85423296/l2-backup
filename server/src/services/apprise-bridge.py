#!/usr/bin/env python3
"""L2 云备份 Apprise 投递桥。

Node 控制面把一次投递的渠道 URL 与通知正文作为单个 JSON 对象写入本进程
标准输入，本脚本使用已安装并锁定版本的 Apprise 运行时真实发送，并把结
果作为单个 JSON 对象写回标准输出。

安全约束：
- 渠道密钥只通过标准输入的结构化输入传递，绝不进入命令行参数或环境变量；
- 所有输出（状态、日志、错误）在写回前统一脱敏，避免 URL、Token、
  长随机串等凭据形态进入控制面日志或数据库；
- 只要协议执行完成，无论投递成败都以退出码 0 结束并输出一个 JSON 对象；
  非 0 退出码仅表示桥接协议本身损坏（输入非法、运行时缺失等）。

输入 JSON 字段：
  urls     必填，字符串数组，Apprise 渠道 URL（每渠道一个 URL）；
  title    选填，通知标题；
  body     必填，通知正文；
  timeout  选填，整个通知调用的秒级超时（交由 Apprise 自身执行）；
  type     选填，notify 类型（info/success/warning/failure），默认 info。

输出 JSON 字段：
  ok       bool，是否全部发送成功；
  status   SUCCESS/FAILURE/NOMATCH/PARTIAL/TIMEOUT/ADD_FAILED/
           RUNTIME_MISSING/BAD_INPUT/ERROR；
  total    实际派发的 Apprise 服务数；
  notified 成功送达的服务数；
  logs     脱敏后的关键日志（最多 12 条，每条最多 400 字符）；
  version  Apprise 运行时版本（运行时可用时提供）。
"""

import json
import logging
import re
import sys

MAX_LOG_ENTRIES = 12
MAX_MESSAGE_CHARS = 400

# 任何 URL（含 Apprise 渠道 URL 与厂商 API 地址）整体替换，防止携带密钥路径外泄。
SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s\"'<>]+")
# key=/token=/secret= 等赋值形态只保留字段名。
ASSIGNMENT_RE = re.compile(
    r"(?i)\b(key|token|secret|password|passwd|access[_-]?token|send[_-]?key|"
    r"corp[_-]?secret|authorization|bearer)\b(\s*[=:]\s*)[^\s,;'\"]+"
)
# 20 字符以上的不透明长串（密钥、签名、哈希）整体隐藏。
OPAQUE_RE = re.compile(r"\b[A-Za-z0-9_-]{20,}\b")
# Apprise 校验日志中的括号取值（如 "Webhook Key (xxx) was specified"）同样隐藏。
PAREN_VALUE_RE = re.compile(
    r"(?i)\b(key|token|secret|password|access[_-]?token|send[_-]?key)\s*(\()[^)]+(\))"
)


def sanitize(text):
    """把日志或错误内容脱敏后截断到安全长度。"""
    value = SCHEME_RE.sub("<地址已脱敏>", str(text))
    value = PAREN_VALUE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<已脱敏>{m.group(3)}", value)
    value = ASSIGNMENT_RE.sub(lambda m: m.group(1) + m.group(2) + "<已脱敏>", value)
    value = OPAQUE_RE.sub("<已脱敏>", value)
    return value[:MAX_MESSAGE_CHARS]


class _Capture(logging.Handler):
    """收集 Apprise 运行时发出的 WARNING 及以上日志，逐条脱敏。"""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.records = []

    def emit(self, record):
        try:
            self.records.append(sanitize(record.getMessage()))
        except Exception:
            pass


def _finish(payload):
    json.dump(payload, sys.stdout, ensure_ascii=False)
    sys.stdout.flush()
    return 0


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    try:
        request = json.load(sys.stdin)
    except Exception:
        return _finish({"ok": False, "status": "BAD_INPUT", "logs": ["桥接输入不是有效 JSON"]})

    if not isinstance(request, dict):
        return _finish({"ok": False, "status": "BAD_INPUT", "logs": ["桥接输入必须是 JSON 对象"]})

    urls = request.get("urls")
    if not isinstance(urls, list) or not urls or not all(isinstance(u, str) and u for u in urls):
        return _finish({"ok": False, "status": "BAD_INPUT", "logs": ["桥接输入缺少有效的 urls 列表"]})

    try:
        timeout = float(request.get("timeout") or 0)
        if timeout < 0:
            timeout = 0
    except (TypeError, ValueError):
        timeout = 0

    title = str(request.get("title") or "")
    body = str(request.get("body") or "")
    notify_type = str(request.get("type") or "info")

    try:
        import apprise
        from apprise import Apprise
    except ImportError:
        return _finish({
            "ok": False,
            "status": "RUNTIME_MISSING",
            "logs": ["Python 运行时缺少 apprise 包，请按部署文档安装锁定版本"],
        })

    capture = _Capture()
    logger = logging.getLogger(apprise.LOGGER_NAME)
    logger.addHandler(capture)
    try:
        apobj = Apprise()
        if not all(apobj.add(url) for url in urls):
            return _finish({
                "ok": False,
                "status": "ADD_FAILED",
                "logs": (capture.records or ["渠道 URL 无法被 Apprise 解析"])[:MAX_LOG_ENTRIES],
                "version": apprise.__version__,
            })
        result = apobj.notify(
            body=body,
            title=title,
            notify_type=notify_type,
            body_format="text",
            timeout=timeout,
        )
        messages = [sanitize(entry.message) for entry in result.logs()]
        return _finish({
            "ok": bool(result),
            "status": result.status.name,
            "total": len(result),
            "notified": sum(1 for item in result if bool(item)),
            "logs": messages[:MAX_LOG_ENTRIES],
            "version": apprise.__version__,
        })
    except Exception as error:
        return _finish({
            "ok": False,
            "status": "ERROR",
            "logs": (capture.records + [sanitize(str(error))])[:MAX_LOG_ENTRIES],
            "version": apprise.__version__,
        })
    finally:
        logger.removeHandler(capture)


if __name__ == "__main__":
    sys.exit(main())
