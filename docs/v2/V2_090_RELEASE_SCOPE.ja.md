# V2 v0.9.0 release scope / 受入

> 英語版 [V2_090_RELEASE_SCOPE.md](V2_090_RELEASE_SCOPE.md) を canonical とします。

## Scope と identity

source-only pre-release。#419 の型付き操作目的・HMAC 照合、#415 の証跡
予備領域・型付き容量観測、#426 の任意 Shell 隔離解除 NO-GO を含みます。
package 0.9.0、live control/capability/registry/Hub-Agent 13/9/8/6、
durable execution-safety 16、Agent M1 6。raw command の標準記録、再実行、
推測による settlement、recovery authority の拡張は行いません。
Hosted support は v0.11.0、V1 retirement は v0.10.0、#420 は別研究です。

## 受入記録

[PR #431](https://github.com/git-ksk/computer-use-mcp-gateway/pull/431) に
試験 source、障害試験、修正、最終 CI を記録します。953d972 は CI 15/15、
library 726、selected integration 15、strict Clippy に合格。隔離 APFS/HFS+
実 ENOSPC、HFS+ の結果消失・Agent 再起動・署名付き証跡照合を replay なしで
確認しました。Hub 永続化失敗時の隔離維持、HTTP MCP 監査・鍵不在も合格。
同一 tree の ARM64 CI artifact の checksum・smoke に合格しました。
実機 v0.5.0 -> v0.9.0 candidate upgrade、認証済み MCP status/live key/
storage/GUI geometry/Shell/get_operation/旧形式が合格。旧 Hub の status
root 不足は installer-only 修正 f92e604 で対応し、Python 52 件に合格。
実機設定を鍵の rotation なしに修正し、既存 exact principal/device にだけ
容量観測 grant を追加しました。旧 rollback 資産の hash と reader も合格。

実 v0.8.0 source から生成した v15 Hub/Agent state を v0.9.0 で復元、
隔離・replay deny を維持して v16 を追記。旧版による新 state 拒否と旧 copy
の読取も確認しました。隔離環境の互換性試験であり、実 v0.8 deployment
または本番 rollback ではありません。新版操作後に旧 checkpoint を上書き
しません。完全枯渇時は遠隔観測が失敗し得るため local 診断を使います。
予備領域は best-effort、証跡消失時は隔離が長期化し得ます。

## レビューと公開境界

maintainer の依頼により実装担当による self-review を採用し、独立レビュー
とはしません。#426 の NO-GO と既存安全性を維持します。公開前に exact
source CI/artifact を PR #431 に記録します。公式 binary asset、
SBOM/provenance、notarization は主張しません。Linux/Windows の新たな
物理 support claim も追加せず、Hosted default を有効にしません。本番の
rollback 実行は主張せず、旧資産・新証跡を保全します。
