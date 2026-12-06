# Boltchain 正式鏈（主網）

正式鏈從 **2026-12-07 00:00（UTC+8）** 開始出塊。和測試網一樣，它先用 RandomBOLT 挖礦，質押夠多後由委員會確認檢查點（階段 B），最後自動切換到 PoS（ADR 0007）。

- 沒有創世分配、沒有預挖、沒有特殊錢包：BOLT 只能靠挖礦取得。
- genesis 沒有驗證者、多簽或管理員；系統合約不可升級，規則只能靠硬分叉修改（ADR 0008）。
- 正式鏈的 BOLT 有實際價值。金鑰與錢包請加密並離線備份；遺失無法找回。

測試網的設定見 [`testnet.md`](testnet.md)，兩者的對照見根目錄的 [`README.md`](../README.md#正式鏈與測試鏈)。

## 網路參數

| 項目 | 值 |
| --- | --- |
| Chain ID | 8017 |
| genesis | [`genesis/mainnet.json`](../genesis/mainnet.json)，時間戳 `1796572800`（2026-12-06 16:00 UTC），區塊雜湊 `0xd24b18c68906f226a0546842bb43716b701642b0a9120dbba6119c7eb37c9336` |
| 代幣 | BOLT |
| 挖礦 | RandomBOLT，目標 12 秒一塊，ASERT 半衰期 1 小時，起始難度 `0x40000` |
| epoch | 14,400 個 slot（挖礦階段 12 秒一塊，約 2 天；PoS 階段 6 秒一塊，約 1 天） |
| 委員會 | 512 席 |
| 階段 B 門檻 | 32 位驗證者、共 1,000,000 BOLT，連續 14 個 epoch |
| PoS 門檻 | 128 位驗證者、共 10,000,000 BOLT，連續 14 個 epoch |
| 最低質押 | 64 BOLT；解除質押等待 14 個 epoch |
| 區塊獎勵 | 每塊 32 BOLT（共識 31 + 存儲 1），每 4 年減半，最後固定為每塊 2 BOLT，沒有總量上限（ADR 0012） |
| gas limit | 30,000,000；最低 base fee 0.01 gwei |
| 歷史保留窗口 | 7 個 epoch（更舊的由被指派的節點保存並接受抽查） |

所有系統合約從 genesis 起就在，不經過硬分叉：

| 位址 | 合約 |
| --- | --- |
| `0xB017…0001` | `StakingManager` |
| `0xB017…0002` | `ConsensusRegistry` |
| `0xB017…0003` | `RewardDistributor` |
| `0xB017…0005` | `SwarmStorage` |
| `0xB017…0006` | `ComputeMarket` |
| `0xB017…0007` | `ModelRegistry` |
| `0xB017…0008` | `ImageRegistry` |
| `0xB017…0009` | `TeeCollateral`（信任根是 Intel SGX Root CA；初始是空的，要有人提交 Intel 附帶資料） |
| `0xB017…000A` | `TdxVerifier` |
| `0xB017…000B` | `EnclaveLease` |
| `0xB017…000C` | `LimitedWallet` |

測試網上的 Uniswap v4 與存證 `Certificates` 合約**沒有**部署在正式鏈（Uniswap v4 core 是 BUSL-1.1，主網使用要先取得授權）。

## 公開端點

| 用途 | 位址 |
| --- | --- |
| 區塊鏈瀏覽器 | <https://boltchain.cafeca.io>（繁體中文與英文） |
| Bootnode | 內建清單 `/dnsaddr/node001.cafeca.io` – `/dnsaddr/node009.cafeca.io`，埠 8017（QUIC/UDP 與 TCP）；啟動時加 `--mainnet-bootnodes` |
| JSON-RPC | 尚未提供公開 RPC，請連自己節點的 `http://127.0.0.1:8545` |

bootnode 的位址與 peer ID 由 DNS 的 `_dnsaddr` TXT 記錄公布（格式見 [`genesis/README.md`](../genesis/README.md#bootstrap-節點)），換主機時只改 DNS，不必更新客戶端。

MetaMask：新增網路。網路名稱填 `Boltchain`，RPC 填你自己節點的 RPC（例如 `http://127.0.0.1:8545`），Chain ID 填 `8017`，貨幣符號填 `BOLT`，區塊瀏覽器填 `https://boltchain.cafeca.io`。

## 取得執行檔

```sh
git clone https://github.com/CAFECA-IO/Boltchain && cd Boltchain
cargo build --release -p boltchain
./target/release/boltchain genesis inspect genesis/mainnet.json   # 區塊雜湊應與上表一致
```

從原始碼編譯需要 Rust 1.95、cmake、clang（libclang）與 C++ 編譯器。發布 tag 之後，GitHub Releases 會有 Linux x86_64、Linux ARM64（樹莓派）與 macOS ARM64 的執行檔。

## 挖礦

```sh
B=./target/release/boltchain
$B wallet new --out ~/.boltchain/wallet.json                    # 設定密碼；記下地址並離線備份
$B mine --genesis genesis/mainnet.json --datadir ~/.boltchain/data \
  --mainnet-bootnodes --beneficiary <你的地址> \
  --randomx-fast --mining-threads 4 --metrics 127.0.0.1:9017
```

- 可以在 genesis 時間之前啟動：genesis 前 15 秒以內的區塊才會被接受，更早挖出的區塊會被拒絕。
- `--randomx-fast` 需要每把金鑰 2 GiB 記憶體，雜湊速度約快 8 倍；記憶體少於 4 GiB 的機器請拿掉。
- 家用網路最好把 UDP 與 TCP 8017 轉發到這台機器；沒有轉發時節點會試 UPnP、AutoNAT、中繼與打洞。

## 成為驗證者

```sh
$B keys new --out ~/.boltchain/validator.json                   # EIP-2335 加密，權限 0600
$B wallet stake --wallet ~/.boltchain/wallet.json --key ~/.boltchain/validator.json --amount 64
$B wallet set-peer --wallet ~/.boltchain/wallet.json --key ~/.boltchain/validator.json \
  --node-key ~/.boltchain/data/node.key
$B validator --genesis genesis/mainnet.json --datadir ~/.boltchain/data --mainnet-bootnodes \
  --key ~/.boltchain/validator.json [--mine --beneficiary <你的地址>]
```

- **正式鏈拒絕未加密的驗證者金鑰**。測試網留下的未加密檔案請用 `boltchain keys encrypt --key 舊檔 --out 新檔` 轉換；`--plain` 不能用在正式鏈。
- 背景執行時，把密碼放進只有自己能讀的檔案（`chmod 600`），啟動時設定 `BOLT_PASSWORD_FILE=<檔案>`。
- 沒有公布歷史節點（`set-peer`）的驗證者被抽查時一律算失敗，每次罰 1% 質押；雙重簽署罰 5%。
- 同一把驗證者金鑰不要同時在兩個節點上執行。

## 監看

- `curl 127.0.0.1:9017/health`：高度、階段、peer 數、最終區塊、快照高度。
- `curl 127.0.0.1:9017/metrics`：Prometheus 格式。
- 瀏覽器的「網路」頁列出線上節點的版本與國家；`https://boltchain.cafeca.io/api/status` 有目前高度與階段。
- 回報問題：GitHub issue，附上 `/health` 輸出、日誌中的 `WARN` 與 `ERROR`、作業系統與網路環境。
