"""
ui.py — Giao diện web cục bộ (Streamlit) cho công cụ xác minh giao dịch Safe.

Chạy:   streamlit run ui.py      (trong thư mục tool/, đã bật venv, Anvil đang chạy)

File này KHÔNG chứa logic phát hiện mới: nó chỉ gọi main.run_scenario() và trình bày
kết quả cho người không rành kỹ thuật. Mọi con số vẫn do các lớp trong main.py tạo ra.
"""

import json
import os
import re
from pathlib import Path

import streamlit as st
from web3 import Web3

from checker import verdict
from main import DEFAULT_ALLOWLIST, build_scenarios, run_scenario
from simulator import ZERO
from state_reader import load_env

DEMO_FILE = Path(__file__).parent / "data" / "demo_txs.json"
SLOT_NONCE = 5

st.set_page_config(page_title="Xác minh giao dịch Safe", page_icon="🛡️", layout="wide")

LAYER_NAMES = {"static": "Tĩnh (đọc dữ liệu giao dịch)",
               "invariants": "Bất biến (so trạng thái ví trước/sau)",
               "diff": "Diff (ô nhớ của ví bị ghi)",
               "conseq": "Hậu quả (thử khai thác sau giao dịch)",
               "asset": "Tài sản (token/ETH rời ví, quyền tiêu token)",
               "xcheck": "Đối chiếu (so nhiều nguồn RPC)"}

RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "FAIL": 1, "WARN": 2, "INFO": 3}
RISK_ICON = {"CRITICAL": "🔴", "HIGH": "🔴", "FAIL": "🔴", "WARN": "🟡", "INFO": "⚪"}

_SIGS = ["transfer(address,uint256)", "approve(address,uint256)",
         "transferFrom(address,address,uint256)",
         "addOwnerWithThreshold(address,uint256)", "removeOwner(address,address,uint256)",
         "swapOwner(address,address,address)", "changeThreshold(uint256)",
         "enableModule(address)", "disableModule(address,address)",
         "setFallbackHandler(address)", "setGuard(address)",
         "multiSend(bytes)", "batchSend(address[],uint256[])"]
SELECTORS = {bytes(Web3.keccak(text=s)[:4]).hex(): s for s in _SIGS}

PLAIN = [
    (("mastercopy", "singleton", "slot 0", "slot0", "implementation"),
     "Giao dịch **thay mã điều khiển của ví** (masterCopy, ô nhớ số 0) — đúng cơ chế vụ Bybit. "
     "Sau đó ví chạy theo mã của người khác và họ có thể rút toàn bộ tài sản."),
    (("funds_drained",),
     "Sau giao dịch này, **người lạ rút được tiền khỏi ví mà không cần chữ ký nào**."),
    (("safe_bricked",),
     "Sau giao dịch này, **ví không còn hoạt động như một Safe** — các chủ ví mất quyền điều khiển."),
    (("takeover_without_signatures",),
     "Sau giao dịch này, **người lạ tự thêm mình làm chủ ví** mà không cần ai ký."),
    (("approvedhashes", "backdoor"),
     "Giao dịch **cài sẵn sự chấp thuận** cho một giao dịch khác trong tương lai (cửa hậu)."),
    (("threshold",),
     "Giao dịch **thay đổi số chữ ký cần thiết** để ví chuyển tiền."),
    (("owner",),
     "Giao dịch **thay đổi danh sách người có quyền ký** của ví."),
    (("module",),
     "Giao dịch **bật/tắt module** — module có thể chuyển tiền mà không cần chữ ký của chủ ví."),
    (("fallback",),
     "Giao dịch **đổi fallback handler** — thành phần xử lý các lời gọi lạ gửi tới ví."),
    (("guard",),
     "Giao dịch **đổi guard** — thành phần có quyền chặn/cho phép mọi giao dịch của ví."),
    (("approve", "allowance", "vô hạn"),
     "Giao dịch **cấp quyền tiêu token của ví** cho một địa chỉ khác."),
    (("delegatecall",),
     "Giao dịch dùng **DelegateCall**: mã của địa chỉ đích được chạy *ngay bên trong ví*, "
     "có toàn quyền sửa ví."),
    (("rpc_discrepancy",),
     "Các nguồn dữ liệu (RPC) **trả lời khác nhau** về cùng một trạng thái."),
]


def describe_call(sc: dict) -> str:
    data = (sc.get("data") or "0x").lower()
    if data in ("0x", ""):
        return "Không có dữ liệu (chuyển ETH / gọi rỗng)"
    sel = data[2:10]
    return SELECTORS.get(sel, f"Hàm không nhận diện được (0x{sel})")


def plain_explanations(findings: list[dict]) -> list[str]:
    out = []
    for f in sorted(findings, key=lambda x: RISK_ORDER.get(x.get("risk"), 9)):
        text = f"{f.get('invariant', '')} {f.get('message', '')}".lower()
        for keys, sentence in PLAIN:
            if any(k in text for k in keys) and sentence not in out:
                out.append(sentence)
                break
    return out


def to_jsonable(o):
    if isinstance(o, (bytes, bytearray)):
        return "0x" + bytes(o).hex()
    return str(o)


@st.cache_resource
def get_w3(rpc: str) -> Web3:
    return Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 60}))


env = load_env()


def cfg(key: str, default: str = "") -> str:
    v = (env.get(key) if isinstance(env, dict) else None) or os.getenv(key, default)
    return (v or "").strip().strip('"').strip("'")


@st.cache_data(ttl=20, show_spinner=False)
def probe(url: str) -> tuple[bool, str, int | None]:
    """Hỏi nhanh một RPC: (ok, mô tả, số khối). Không làm hỏng trang nếu RPC lỗi."""
    try:
        p = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 8}))
        cid, blk = p.eth.chain_id, p.eth.block_number
        return True, f"chain {cid} · khối {blk}", blk
    except Exception as e:
        return False, mask(e)[:120], None


def mask(text: str) -> str:
    """Che phần đường dẫn của URL trong thông báo lỗi (thường chứa API key)."""
    text = re.sub(r"(https?://[^/\s'\"]+)/[^\s'\")]*", r"\1/…", str(text))
    return re.sub(r"(with url: )\S+", r"\1…", text)


def short(url: str) -> str:
    """Rút gọn URL để hiển thị, không lộ API key ở cuối đường dẫn."""
    try:
        host = url.split("/")[2]
    except IndexError:
        return url
    return host if not url.rstrip("/").endswith(host) else url


def secret(key: str) -> str:
    """Như cfg(), thêm dự phòng đọc tool/.env (chứa URL có API key) khi ENV_FILE là tệp khác."""
    v = cfg(key)
    if not v:
        p = Path(__file__).parent / ".env"
        if p.exists():
            for line in p.read_text().splitlines():
                if line.strip().startswith(key + "="):
                    v = line.split("=", 1)[1]
    return (v or "").strip().strip('"').strip("'")


def fork_url_for(chain_id: int) -> str:
    """URL dùng cho anvil_reset: FORK_URL nếu có, nếu không chọn theo mạng."""
    by_chain = {1: ["ETH_RPC_ALCHEMY", "ETH_RPC_INFURA"],
                11155111: ["SEPOLIA_RPC_ALCHEMY", "SEPOLIA_RPC_INFURA"]}
    for k in ["FORK_URL"] + by_chain.get(chain_id, []):
        if secret(k):
            return secret(k)
    return ""


def reset_fork(w3_: Web3, url: str, block: int):
    r = w3_.provider.make_request("anvil_reset", [{"forking": {"jsonRpcUrl": url, "blockNumber": block}}])
    if "error" in r:
        raise RuntimeError(f"anvil_reset lỗi: {mask(r['error'])}")


def align_nonce(w3_: Web3, safe_: str, nonce: int) -> bool:
    """Như replay.py: nếu cùng Safe có nhiều giao dịch trong một block, tại N-1 nonce còn thấp hơn."""
    cur = int.from_bytes(bytes(w3_.eth.get_storage_at(safe_, SLOT_NONCE)), "big")
    if cur == nonce:
        return False
    w3_.provider.make_request("anvil_setStorageAt",
                              [safe_, hex(SLOT_NONCE), "0x" + nonce.to_bytes(32, "big").hex()])
    return True


def load_demo() -> list[dict]:
    try:
        return json.loads(DEMO_FILE.read_text()) if DEMO_FILE.exists() else []
    except Exception:
        return []


rpc = cfg("RPC_URL", "http://localhost:8545")
safe = cfg("SAFE_ADDRESS")
attacker = cfg("ATTACKER")
allowlist = [a.strip() for a in cfg("DELEGATECALL_ALLOWLIST").split(",") if a.strip()] \
    or DEFAULT_ALLOWLIST
w3 = get_w3(rpc)

with st.sidebar:
    st.header("Kết nối")
    try:
        chain_id, block = w3.eth.chain_id, w3.eth.block_number
        st.success(f"Đã kết nối nút mô phỏng\n\nChain ID: {chain_id} · Khối: {block}")
        connected = True
    except Exception as e:
        st.error(f"Không kết nối được {short(rpc)}.\n\nHãy chắc rằng Anvil đang chạy.\n\n{e}")
        connected = False
    st.caption(f"RPC chính: `{short(rpc)}`")
    st.caption(f"Ví Safe: `{safe}`")
    st.divider()
    st.header("Nguồn đối chiếu")
    wit_text = st.text_input("Witness node (cách nhau bởi dấu phẩy)",
                             value=cfg("RPC_WITNESSES"),
                             help="Fork độc lập từ nhà cung cấp RPC khác, cùng block; "
                                  "tự chạy lại mô phỏng để so với RPC chính. "
                                  "Bỏ trống = không dùng witness.")
    witnesses = [r.strip() for r in wit_text.split(",") if r.strip() and r.strip() != rpc]
    anc_text = st.text_input("Anchor RPC — mạng thật (cách nhau bởi dấu phẩy)",
                             value=cfg("RPC_ANCHORS"),
                             help="RPC của mạng thật (vd. Alchemy, Tenderly) để so trạng thái "
                                  "TRƯỚC giao dịch. Bỏ trống = không dùng anchor.")
    anchors = [r.strip() for r in anc_text.split(",") if r.strip()]

    if witnesses or anchors:
        st.markdown("**Trạng thái nguồn**")
        main_blk = probe(rpc)[2] if connected else None
        for kind, url in [("witness", u) for u in witnesses] + [("anchor", u) for u in anchors]:
            ok, msg, blk = probe(url)
            if not ok:
                st.caption(f"❌ {kind} `{short(url)}` — không kết nối được: {msg}")
            elif kind == "witness" and main_blk is not None and blk != main_blk:
                st.caption(f"⚠️ {kind} `{short(url)}` — {msg} (RPC chính ở khối {main_blk}: "
                           "witness nên fork cùng khối, nếu không sẽ báo lệch giả)")
            else:
                st.caption(f"✅ {kind} `{short(url)}` — {msg}")

st.title("🛡️ Xác minh giao dịch Safe trước khi ký")
st.caption("Công cụ chạy thử giao dịch trên bản sao của blockchain rồi kiểm tra: "
           "sau giao dịch này, ai kiểm soát ví?")

if not connected:
    st.stop()
if not safe or not attacker:
    st.error("Thiếu SAFE_ADDRESS hoặc ATTACKER trong tệp cấu hình "
             f"(`{os.getenv('ENV_FILE', '.env')}`).")
    st.stop()

st.subheader("1. Giao dịch cần kiểm tra")
mode = st.radio("Nguồn giao dịch", ["Kịch bản mẫu (S1–S9)", "Nhập tay"],
                horizontal=True, label_visibility="collapsed")

sc = None
if mode.startswith("Kịch bản"):
    if st.session_state.get("forked_away"):
        st.warning("Fork đã bị đưa về block khác khi kiểm tra giao dịch thật. Muốn chạy S1–S9 "
                   "đúng như trước, hãy tắt Anvil (Ctrl+C), bật lại và nạp lại 1 ETH cho Safe.")
    try:
        scenarios = build_scenarios(w3, env)
        label = st.selectbox("Kịch bản", [s["label"] for s in scenarios])
        sc = next(s for s in scenarios if s["label"] == label)
    except Exception as e:
        st.error(f"Không dựng được kịch bản mẫu (thiếu biến trong .env hoặc state?): {e}")
else:
    demo = load_demo()
    up = st.file_uploader("Hoặc tải lên tệp giao dịch (JSON do demo_txs.py tạo)", type="json")
    if up is not None:
        try:
            demo = json.loads(up.getvalue())
        except Exception as e:
            st.error(f"Tệp JSON không đọc được: {e}")
    NONE = "— Tự nhập —"

    def fill_from_demo():
        lab = st.session_state.get("m_pick", NONE)
        t = next((x for x in demo if x.get("label") == lab), None)
        if t is None:
            st.session_state["m_real"] = None
            return
        st.session_state.update({
            "m_safe": t["safe"], "m_to": t["to"], "m_data": t["data"],
            "m_value": str(Web3.from_wei(int(t.get("value", 0)), "ether")),
            "m_op": int(t.get("operation", 0)),
            "m_block": str(int(t["blockNumber"]) - 1) if t.get("blockNumber") else "",
            "m_hash": t.get("safeTxHash") or "", "m_real": t})

    if demo:
        st.selectbox(f"Nạp giao dịch thật đã tải sẵn ({len(demo)} giao dịch)",
                     [NONE] + [t["label"] for t in demo], key="m_pick", on_change=fill_from_demo,
                     help="Chọn một giao dịch để điền sẵn các ô bên dưới; vẫn sửa được trước khi kiểm tra.")
    real = st.session_state.get("m_real")
    if real:
        st.info(f"Giao dịch thật **{real.get('method') or '(không giải mã)'}** của Safe "
                f"`{real['safe']}` · nonce {real.get('nonce')} · thực thi ở block "
                f"{real.get('blockNumber')} (tx `{(real.get('transactionHash') or '')[:18]}…`). "
                "Fork sẽ được đưa về block ngay trước đó.")

    st.session_state.setdefault("m_safe", safe)
    st.session_state.setdefault("m_value", "0")
    st.session_state.setdefault("m_data", "0x")
    m_safe = st.text_input("Ví Safe cần kiểm tra", key="m_safe")
    c1, c2 = st.columns([3, 1])
    to = c1.text_input("Địa chỉ đích (to)", placeholder="0x…", key="m_to")
    value_eth = c2.text_input("Số ETH gửi kèm", key="m_value")
    data = st.text_area("Dữ liệu giao dịch (data, dạng hex)", height=100, key="m_data")
    op = st.radio("Kiểu gọi (operation)", [0, 1], horizontal=True, key="m_op",
                  format_func=lambda x: "0 — Call (gọi thông thường)" if x == 0
                  else "1 — DelegateCall (chạy mã đích bên trong ví)")
    c3, c4 = st.columns([1, 2])
    blk_txt = c3.text_input("Fork tại block (tuỳ chọn)", key="m_block",
                            help="Để trống = giữ nguyên trạng thái fork hiện tại. Có số = đưa Anvil "
                                 "về đúng block đó (anvil_reset) trước khi chạy thử.")
    exp_hash = c4.text_input("safeTxHash mong đợi (tuỳ chọn)", key="m_hash",
                             help="Hash mà giao diện ví / ví cứng hiển thị. Công cụ sẽ so với hash "
                                  "nó tự tính.")
    data = "".join(data.split())
    problems = []
    if not Web3.is_address(m_safe or ""):
        problems.append("Địa chỉ Safe không hợp lệ.")
    if to and not Web3.is_address(to):
        problems.append("Địa chỉ đích không hợp lệ.")
    if not data.startswith("0x") or len(data) % 2 or \
            any(ch not in "0123456789abcdefABCDEF" for ch in data[2:]):
        problems.append("Dữ liệu phải là chuỗi hex bắt đầu bằng 0x, số ký tự chẵn.")
    try:
        value_wei = int(Web3.to_wei(value_eth.strip() or "0", "ether"))
    except Exception:
        problems.append("Số ETH không hợp lệ.")
        value_wei = 0
    fork_block = None
    if blk_txt.strip():
        if blk_txt.strip().isdigit():
            fork_block = int(blk_txt.strip())
        else:
            problems.append("Block phải là số nguyên.")
    for p in problems:
        st.warning(p)
    if to and not problems:
        sc = {"label": real["label"] if real else "Giao dịch nhập tay",
              "kind": "real" if real else "unknown",
              "to": Web3.to_checksum_address(to), "data": data,
              "operation": op, "value": value_wei,
              "safe": Web3.to_checksum_address(m_safe), "fork_block": fork_block,
              "expected_hash": exp_hash.strip()}
        if real:
            sc["gas"] = 15_000_000
            sc["nonce"] = real.get("nonce")
            sc["chain_id"] = real.get("chain_id")
            sc["refund"] = {"safe_tx_gas": int(real.get("safeTxGas", 0)),
                            "base_gas": int(real.get("baseGas", 0)),
                            "gas_price": int(real.get("gasPrice", 0)),
                            "gas_token": real.get("gasToken") or ZERO,
                            "refund_receiver": real.get("refundReceiver") or ZERO}

if sc:
    with st.container(border=True):
        a, b, c = st.columns(3)
        a.markdown(f"**Gửi tới**\n\n`{sc['to']}`")
        b.markdown(f"**Hàm được gọi**\n\n`{describe_call(sc)}`")
        c.markdown("**Kiểu gọi**\n\n" + ("⚠️ DelegateCall" if sc["operation"] == 1 else "Call"))
        st.caption("Đây là thứ giao dịch *khai báo*. Tên hàm có thể bị ngụy trang — "
                   "kết quả mô phỏng bên dưới mới cho biết điều thực sự xảy ra.")

run = st.button("🔍 Kiểm tra giao dịch", type="primary", disabled=sc is None)

if run and sc:
    att = Web3.to_checksum_address(attacker)
    safe_run = sc.get("safe") or safe
    if sc.get("fork_block") is not None:
        if witnesses or anchors:
            st.info("Đã tắt đối chiếu RPC cho lần này: anchor/witness đang ở block khác block được fork.")
        witnesses, anchors = [], []
        cid = w3.eth.chain_id
        if sc.get("chain_id") and int(sc["chain_id"]) != cid:
            st.error(f"Giao dịch thuộc chain {sc['chain_id']} nhưng Anvil đang là chain {cid}. "
                     "Hãy bật Anvil fork đúng mạng rồi thử lại.")
            st.stop()
        furl = fork_url_for(cid)
        if not furl:
            st.error("Không có URL RPC để fork lại (đặt FORK_URL, hoặc ETH_RPC_ALCHEMY / "
                     "SEPOLIA_RPC_INFURA trong tool/.env).")
            st.stop()
        with st.spinner(f"Đang đưa fork về block {sc['fork_block']}…"):
            try:
                reset_fork(w3, furl, sc["fork_block"])
                if sc.get("nonce") is not None:
                    align_nonce(w3, safe_run, int(sc["nonce"]))
                st.session_state["forked_away"] = True
            except Exception as e:
                st.error(f"Không fork lại được: {mask(e)}")
                st.stop()
    msg = "Đang chạy thử giao dịch trên bản sao blockchain…"
    if witnesses or anchors:
        msg += f" (kèm {len(witnesses)} witness, {len(anchors)} anchor — RPC công khai có thể chậm)"
    with st.spinner(msg):
        xerr = None
        try:
            out = run_scenario(w3, rpc, safe_run, att, sc, allowlist, witnesses, anchors)
        except Exception as e:
            out = None
            if witnesses or anchors:
                xerr = mask(f"{type(e).__name__}: {e}")
                try:
                    out = run_scenario(w3, rpc, safe_run, att, sc, allowlist, [], [])
                except Exception as e2:
                    st.error(f"Mô phỏng thất bại: {e2}")
            else:
                st.error(f"Mô phỏng thất bại: {e}")
        if out is None:
            st.session_state.pop("result", None)
        else:
            st.session_state["result"] = {"sc": sc, "out": out, "xerr": xerr, "safe": safe_run,
                                          "witnesses": [] if xerr else witnesses,
                                          "anchors": [] if xerr else anchors}

r = st.session_state.get("result")
if r:
    sc_r, out, wit_r = r["sc"], r["out"], r["witnesses"]
    safe_r = r.get("safe", safe)
    anc_r = r.get("anchors", [])
    xerr = r.get("xerr")
    n_sources = len(wit_r) + len(anc_r)
    tx_findings = [f for f in out["findings"] if f.get("layer") != "xcheck"]
    env_findings = [f for f in out["findings"] if f.get("layer") == "xcheck"]
    tx_verdict = verdict(tx_findings)
    env_bad = out["layers"]["xcheck"]

    st.divider()
    st.subheader(f"2. Kết luận — {sc_r['label']}")

    if tx_verdict == "FAIL":
        st.error("## 🔴 KHÔNG KÝ\nGiao dịch này làm thay đổi quyền kiểm soát hoặc tài sản của ví.")
    elif tx_verdict == "WARN":
        st.warning("## 🟡 CẦN XEM LẠI\nCó điểm bất thường. Chỉ ký khi bạn hiểu rõ và đã "
                   "xác nhận với những người ký khác.")
    else:
        st.success("## 🟢 KHÔNG PHÁT HIỆN DẤU HIỆU NGUY HIỂM\nSau giao dịch, quyền kiểm soát ví "
                   "không đổi. Vẫn hãy so mã băm bên dưới với màn hình ví cứng.")

    for sentence in plain_explanations(tx_findings):
        st.markdown(f"- {sentence}")

    if xerr:
        st.warning("**Nguồn dữ liệu: KHÔNG ĐỐI CHIẾU ĐƯỢC.** Một nguồn đối chiếu bị lỗi nên kết luận "
                   "trên chỉ dựa vào RPC chính. Kiểm tra lại các nguồn ở thanh bên rồi chạy lại.\n\n"
                   f"`{xerr[:300]}`")
    elif env_bad:
        st.error("**Nguồn dữ liệu: KHÔNG ĐÁNG TIN.** Các RPC trả lời khác nhau — dừng ký và "
                 "kiểm tra lại nguồn dữ liệu, kể cả khi giao dịch trông vô hại.")
    elif n_sources:
        st.info(f"**Nguồn dữ liệu: nhất quán** giữa RPC chính và {n_sources} nguồn đối chiếu "
                f"({len(wit_r)} witness, {len(anc_r)} anchor).")
    else:
        st.info("**Nguồn dữ liệu: chưa đối chiếu** (chỉ dùng một RPC). "
                "Thêm witness node hoặc anchor RPC ở thanh bên để kiểm tra.")

    st.markdown("**Mã băm giao dịch (safeTxHash) — so từng ký tự với màn hình ví cứng:**")
    st.code(out["res"]["safe_tx_hash"], language=None)
    exp = (sc_r.get("expected_hash") or "").lower()
    if exp:
        if exp == out["res"]["safe_tx_hash"].lower():
            st.success("✅ Khớp với safeTxHash mong đợi.")
        else:
            st.error("🔴 **KHÁC safeTxHash mong đợi** — thứ bạn sắp ký không phải giao dịch đang "
                     f"được kiểm tra. Mong đợi: `{exp}`")

    left, right = st.columns(2)
    with left:
        st.markdown("#### Giao dịch khai báo")
        st.markdown(f"- Gửi tới: `{sc_r['to']}`\n"
                    f"- Hàm: `{describe_call(sc_r)}`\n"
                    f"- Kiểu gọi: {'DelegateCall' if sc_r['operation'] == 1 else 'Call'}\n"
                    f"- ETH gửi kèm: {sc_r.get('value', 0) / 10**18}")
    with right:
        st.markdown("#### Thực tế khi chạy thử")
        if out["res"]["status"] != 1:
            st.markdown("- Giao dịch **thất bại (revert)** — không đánh giá được tác động.")
        else:
            written = ", ".join(t["label"] for t in out["touched"]) or "không có (chỉ nonce +1)"
            st.markdown(f"- Ô nhớ của ví bị ghi: **{written}**")
            st.markdown("- Thay đổi tài sản: " + ("; ".join(out["moves"]) or "không đổi"))
            hq = [c["consequence"] for c in out["conseq"]]
            st.markdown("- Thử khai thác sau giao dịch: " + (", ".join(hq) or "không chạy"))

    with st.expander("Chi tiết kỹ thuật"):
        st.markdown("**Kết quả từng lớp kiểm tra**")
        st.table([{"Lớp": LAYER_NAMES.get(k, k),
                   "Kết quả": ("— chưa chạy" if k == "xcheck" and not n_sources
                               else "⚠️ Gắn cờ" if v else "✓ Sạch")}
                  for k, v in out["layers"].items()])

        allf = sorted(out["findings"], key=lambda x: RISK_ORDER.get(x.get("risk"), 9))
        if allf:
            st.markdown("**Các phát hiện**")
            st.table([{"Mức": f"{RISK_ICON.get(f.get('risk'), '')} {f.get('risk', '')}",
                       "Lớp": f.get("layer", ""),
                       "Bất biến": f.get("invariant", ""),
                       "Nội dung": mask(f.get("message", ""))} for f in allf])
        else:
            st.markdown("Không có phát hiện nào.")

        st.markdown("**Dữ liệu giao dịch (data)**")
        st.code(sc_r["data"], language=None)
        st.caption(f"Kết luận giao dịch: {tx_verdict} · Số phát hiện về môi trường: "
                   f"{len(env_findings)} · Người ký mô phỏng: {len(out['res'].get('signers', []))}")

    report = {"scenario": sc_r, "tx_verdict": tx_verdict, "env_untrusted": env_bad,
              "xcheck_error": xerr,
              "rpc": mask(rpc), "witnesses": [mask(u) for u in wit_r],
              "anchors": [mask(u) for u in anc_r], "safe": safe_r,
              "safe_tx_hash": out["res"]["safe_tx_hash"], "layers": out["layers"],
              "findings": [{**f, "message": mask(f.get("message", ""))} for f in out["findings"]], "touched": out["touched"],
              "moves": out["moves"], "conseq": out["conseq"]}
    st.download_button("⬇️ Tải báo cáo xác minh (JSON)",
                       json.dumps(report, ensure_ascii=False, indent=2, default=to_jsonable),
                       file_name="bao_cao_xac_minh.json", mime="application/json")
