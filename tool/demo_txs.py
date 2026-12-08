"""
demo_txs.py — Chuẩn bị sẵn một bộ giao dịch Safe THẬT (đã thực thi) cho chế độ "Nhập tay" của ui.py.

Mỗi giao dịch giữ block đã thực thi; UI sẽ fork Anvil về block N-1 (ngay trước khi giao dịch
thật chạy) rồi mô phỏng lại, nên safeTxHash tính lại phải trùng hash thật.

Kết quả: data/demo_txs.json (ui.py tự đọc; cũng tải lên được trong UI).

Dùng:
  python demo_txs.py --from-real                 # chọn 10 giao dịch đa dạng từ data/real_txs.json
                                                 # (mainnet, đã tải ở bước 8 — không cần mạng)
  python demo_txs.py 0xSafe1 0xSafe2             # tải từ Safe Transaction Service (cần SAFE_API_KEY)
  CHAIN=sep python demo_txs.py 0xSafe...         # mạng Sepolia (mặc định CHAIN=eth là mainnet)
  LIMIT=10                                       # số giao dịch lấy (mặc định 10)
  BLOCK_MIN=21000000 BLOCK_MAX=21500000          # chỉ lấy giao dịch thực thi trong khoảng block này
"""

import json
import os
import sys
from pathlib import Path

from web3 import Web3

from real_txs import _clean, api_get, load_safes
from state_reader import load_env

DATA_DIR = Path(__file__).parent / "data"
REAL_FILE = DATA_DIR / "real_txs.json"
OUT_FILE = DATA_DIR / "demo_txs.json"
CHAIN_IDS = {"eth": 1, "sep": 11155111}
ADMIN = {"addOwnerWithThreshold", "removeOwner", "swapOwner", "changeThreshold",
         "enableModule", "disableModule", "setGuard", "setFallbackHandler", "changeMasterCopy"}
MAX_PAGES = 10


def in_range(t: dict, lo: int | None, hi: int | None) -> bool:
    b = int(t["blockNumber"])
    return (lo is None or b >= lo) and (hi is None or b <= hi)


def method_key(t: dict) -> str:
    return t.get("method") or ("(gọi rỗng)" if t["data"] in ("0x", "") else "(không giải mã)")


def pick_diverse(txs: list[dict], n: int) -> list[dict]:
    """Lấy lần lượt từng loại hàm (hàm quản trị trước) để bộ demo có cả giao dịch thường lẫn
    giao dịch đổi quyền kiểm soát, thay vì 10 lần cùng một kiểu chuyển tiền."""
    groups: dict[str, list[dict]] = {}
    for t in txs:
        groups.setdefault(method_key(t), []).append(t)
    order = sorted(groups, key=lambda k: (k not in ADMIN, -len(groups[k])))
    out = []
    while len(out) < n and any(groups[k] for k in order):
        for k in order:
            if groups[k] and len(out) < n:
                out.append(groups[k].pop(0))
    return out


def fetch(safe: str, chain: str, api_key: str, n: int, lo, hi) -> list[dict]:
    url = (f"https://api.safe.global/tx-service/{chain}/api/v2/safes/{safe}"
           f"/multisig-transactions/?executed=true&limit=100")
    out, pages = [], 0
    while url and len(out) < n and pages < MAX_PAGES:
        page = api_get(url, api_key)
        pages += 1
        for t in page.get("results", []):
            if not (t.get("isExecuted") and t.get("isSuccessful")) or not t.get("blockNumber"):
                continue
            rec = {"safe": Web3.to_checksum_address(t["safe"]), "nonce": int(t["nonce"]),
                   "to": Web3.to_checksum_address(t["to"]), "value": int(t.get("value") or 0),
                   "data": t.get("data") or "0x", "operation": int(t.get("operation") or 0),
                   "safeTxGas": int(t.get("safeTxGas") or 0), "baseGas": int(t.get("baseGas") or 0),
                   "gasPrice": int(t.get("gasPrice") or 0),
                   "gasToken": t.get("gasToken") or "0x" + "0" * 40,
                   "refundReceiver": t.get("refundReceiver") or "0x" + "0" * 40,
                   "blockNumber": int(t["blockNumber"]), "transactionHash": t.get("transactionHash"),
                   "safeTxHash": t.get("safeTxHash"),
                   "method": (t.get("dataDecoded") or {}).get("method")}
            if in_range(rec, lo, hi):
                out.append(rec)
        url = page.get("next")
    return out


def label(t: dict) -> str:
    return (f"{method_key(t)} · Safe {t['safe'][:8]}… · nonce {t['nonce']} · "
            f"block {t['blockNumber']}")


if __name__ == "__main__":
    n = int(os.getenv("LIMIT", "10"))
    lo = int(os.environ["BLOCK_MIN"]) if os.getenv("BLOCK_MIN") else None
    hi = int(os.environ["BLOCK_MAX"]) if os.getenv("BLOCK_MAX") else None
    args = [a for a in sys.argv[1:] if not a.startswith("--")]

    if "--from-real" in sys.argv:
        chain = "eth"
        pool = [t for t in json.loads(REAL_FILE.read_text()) if in_range(t, lo, hi)]
        print(f"{len(pool)} giao dịch trong {REAL_FILE.name} khớp khoảng block")
    else:
        chain = os.getenv("CHAIN", "eth")
        if chain not in CHAIN_IDS:
            sys.exit(f"CHAIN phải là một trong {list(CHAIN_IDS)}")
        env = load_env()
        api_key = _clean(os.getenv("SAFE_API_KEY") or env.get("SAFE_API_KEY", ""))
        if not api_key:
            sys.exit("Thiếu SAFE_API_KEY trong .env")
        pool = []
        for s in load_safes(args):
            try:
                got = fetch(Web3.to_checksum_address(s), chain, api_key, n, lo, hi)
                print(f"{s}: {len(got)} giao dịch")
                pool += got
            except Exception as e:
                print(f"[LỖI] {s}: {e}")

    picked = pick_diverse(pool, n)
    for t in picked:
        t["chain_id"] = CHAIN_IDS[chain]
        t["label"] = label(t)
    if not picked:
        sys.exit("Không có giao dịch nào — nới khoảng block hoặc đổi danh sách Safe.")
    DATA_DIR.mkdir(exist_ok=True)
    OUT_FILE.write_text(json.dumps(picked, indent=2, ensure_ascii=False))
    print(f"\nĐã lưu {len(picked)} giao dịch vào {OUT_FILE}:")
    for t in picked:
        print("  " + t["label"])
