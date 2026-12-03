"""把 overfield-injector.zip 合并进国区游戏 IPA，得到"单个 App 同时跑服务端+客户端"的包。

用法：
    python merge_injected_app.py --base OverField_cn_1.1.12_dumpipa.ipa \
        --injector overfield-injector.zip --out OverField_cn_1.1.12_AllInOne.ipa

做的事：
  1. Payload/ProductName.app/Frameworks/libofhost.dylib      ← 注入用 dylib
  2. Payload/ProductName.app/Frameworks/Python.framework     ← 内嵌 CPython
  3. Payload/ProductName.app/payload/…                       ← 服务端 + 配置 + protobuf
  4. 主程序 Mach-O 里加一条 LC_LOAD_DYLIB("@rpath/libofhost.dylib")
  5. 重新打包成 ipa（不签名，Sideloadly/AltStore 安装时再签）
"""
from __future__ import annotations

import argparse
import os
import shutil
import tempfile
import zipfile

import lief


APP = "Payload/ProductName.app"


def load_injector(path: str, workdir: str) -> str:
    with zipfile.ZipFile(path) as z:
        z.extractall(workdir)
    return workdir


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--injector", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--exe", default="ProductName")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="ofinject_")
    inj_dir = os.path.join(work, "injector")
    os.makedirs(inj_dir, exist_ok=True)
    load_injector(args.injector, inj_dir)

    dylib = os.path.join(inj_dir, "libofhost.dylib")
    pyfw = os.path.join(inj_dir, "Python.framework")
    payload = os.path.join(inj_dir, "payload")
    for p in (dylib, pyfw, payload):
        if not os.path.exists(p):
            raise SystemExit("injector 缺少: " + p)

    out_tmp = args.out + ".tmp"
    shutil.copyfile(args.base, out_tmp)

    zin = zipfile.ZipFile(args.base, "r")
    with zipfile.ZipFile(out_tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == APP + "/" + args.exe:
                # patch main binary: add LC_LOAD_DYLIB
                binary = lief.MachO.parse(list(data))[0]
                binary.add_library("@rpath/libofhost.dylib")
                buf = binary.write_to_bytes()
                data = bytes(buf)
                print("patched load commands of", item.filename)
            zout.writestr(item, data)

        # add libofhost.dylib
        rel = APP + "/Frameworks/libofhost.dylib"
        zout.write(dylib, rel)
        print("added", rel)

        # add Python.framework tree
        count = 0
        for root, _dirs, files in os.walk(pyfw):
            for name in files:
                full = os.path.join(root, name)
                relp = os.path.relpath(full, inj_dir)
                zout.write(full, APP + "/" + relp.replace(os.sep, "/"))
                count += 1
        print("added Python.framework files:", count)

        # add payload (server tar + site-packages)
        count = 0
        for root, _dirs, files in os.walk(payload):
            for name in files:
                full = os.path.join(root, name)
                relp = os.path.relpath(full, inj_dir)
                zout.write(full, APP + "/" + relp.replace(os.sep, "/"))
                count += 1
        print("added payload files:", count)

    zin.close()
    os.replace(out_tmp, args.out)
    print("done:", args.out, round(os.path.getsize(args.out) / 1024 / 1024, 1), "MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
