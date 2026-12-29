#!/usr/bin/env python3
"""Generate release-bound integrity metadata and RouterOS commands from exact bytes."""
import hashlib
import json
import re
from pathlib import Path
import sys
from release_check import SCRIPT_NAMES, VERSION, IMAGE_DIGEST, image_pin, fetch_command


def push_digest(log, version):
    """Use the digest returned by this push, not a later mutable tag lookup."""
    matches=re.findall(r"^"+re.escape(version)+r": digest: (sha256:[0-9a-f]{64}) size: [0-9]+[ \t\r]*$",log,re.M)
    if len(matches)!=1:
        raise ValueError("Expected exactly one pushed manifest digest")
    return matches[0]


def verify_image_manifest(raw, digest, local_id):
    """Check exact manifest bytes and the config ID of the tested local image."""
    if not IMAGE_DIGEST.fullmatch(digest) or not IMAGE_DIGEST.fullmatch(local_id):
        raise ValueError("Invalid registry digest or local image ID")
    # imagetools may append a newline for terminal output.
    candidates=(raw,raw[:-1]) if raw.endswith(b"\n") else (raw,)
    if not any("sha256:"+hashlib.sha256(data).hexdigest()==digest for data in candidates):
        raise ValueError("Registry manifest SHA-256 mismatch")
    manifest=json.loads(raw)
    if (not isinstance(manifest,dict) or manifest.get("schemaVersion")!=2 or
        manifest.get("mediaType") not in ("application/vnd.docker.distribution.manifest.v2+json","application/vnd.oci.image.manifest.v1+json") or
        not isinstance(manifest.get("config"),dict) or manifest["config"].get("digest")!=local_id or
        not isinstance(manifest.get("layers"),list) or not manifest["layers"]):
        raise ValueError("Expected single image manifest for the tested local image")
    return local_id.removeprefix("sha256:")


def generate(root, tag, digest, local_id, registry_manifest):
    if tag != "v"+VERSION:
        raise ValueError("Release tag does not match source version")
    image_id=verify_image_manifest(registry_manifest,digest,local_id)
    image_pin(tag,digest,image_id)
    pin={"image_digest":digest,"image_id":image_id}
    scripts={}
    for name in SCRIPT_NAMES:
        data=(root/name).read_bytes()
        scripts[name]={"sha512":hashlib.sha512(data).hexdigest(),"size":len(data)}
        fetch_command(tag,name,**scripts[name],**pin)
    tar=f"xgw-{VERSION}-arm64.tar"
    with (root/tar).open("rb") as f:
        tar_hash=hashlib.file_digest(f,"sha512").hexdigest()
    manifest={"schema":2,"tag":tag,**pin,"scripts":scripts}
    (root/"release-integrity.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf-8")
    (root/"SHA512SUMS").write_text("".join(f"{meta['sha512']}  {name}\n" for name,meta in scripts.items())+f"{tar_hash}  {tar}\n",encoding="ascii")
    notes=["Бета для ARM64. Переход с 0.9.0 и более ранних версий — чистая установка. См. INSTALL.md.",
           f"Образ ARM64: `ghcr.io/pterodaktil02/xgw:{VERSION}@{digest}`.",
           "Команды ниже привязаны к этому выпуску по длине и SHA-512 RSC, а образ GHCR — по digest и ID конфигурации. Проверка целостности не является независимой подписью автора; доверяйте только проверенному релизу."]
    for name,title in zip(SCRIPT_NAMES,("Установка","Обновление","Откат","Очистка после проверки новой версии", "Подготовка повторного обновления (только после отката)")):
        warning = ""
        if name == "retry.rsc":
            warning = "После успешного отката на предыдущую версию, если требуется повторить именно этот выпуск: скрипт архивирует завершённую резервную копию и удаляет только остановленный контейнер неудачного выпуска. Не запускайте при работающей целевой версии.\n\n"
        notes.append(f"## {title}\n\n{warning}```routeros\n{fetch_command(tag,name,**scripts[name],**pin)}\n```")
    (root/"release-notes.md").write_text("\n\n".join(notes)+"\n",encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv)==4 and sys.argv[1]=="push-digest":
        print(push_digest(Path(sys.argv[3]).read_text(),sys.argv[2]))
    elif len(sys.argv)==5:
        generate(Path.cwd(),sys.argv[1],sys.argv[2],sys.argv[3],Path(sys.argv[4]).read_bytes())
    else:
        raise SystemExit("Usage: release-integrity.py vX.Y.Z sha256:DIGEST sha256:IMAGE_ID manifest.json | push-digest VERSION push.log")
