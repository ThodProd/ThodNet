"""Обновляет русские поля записи ThodNet в catalog.json реестра ThodHUB."""
import io
import json
import sys

path = sys.argv[1]
with io.open(path, encoding="utf-8") as handle:
    data = json.load(handle)

entry = next((app for app in data["apps"] if app.get("id") == "thodnet"), None)
if entry is None:
    raise SystemExit("thodnet not found")

entry["category"] = "Сеть"
entry["kind"] = "Монитор трафика"
entry["description"] = (
    "Граф и карта сетевых соединений: процессы, адреса, "
    "геолокация и блокировка узлов."
)

with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(data, handle, ensure_ascii=False, indent=2)
    handle.write("\n")

print("ok:", ascii(entry["category"]), ascii(entry["kind"]))
