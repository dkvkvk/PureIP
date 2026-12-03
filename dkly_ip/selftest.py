import json

from . import __version__
from .api import ApiError, lookup_dns, lookup_ip
from .config import load_config
from .formatting import dns_lines
from .validate import is_ip


def selftest(queries):
    print("dkly IP Terminal %s — selftest" % __version__)
    key = load_config().get("api_key") or None
    print("api key:", "已配置" if key else "未配置（免 key 模式）")
    for q in queries:
        print("\n== %s" % (q or "(本机 IP)"))
        try:
            if is_ip(q) or not q:
                print(json.dumps(lookup_ip(q, key), ensure_ascii=False, indent=2)[:900])
            else:
                print(json.dumps(dns_lines(lookup_dns(q, key)), ensure_ascii=False)[:600])
        except ApiError as exc:
            print("  ERROR [%s] %s" % (exc.code, exc))
    return 0
