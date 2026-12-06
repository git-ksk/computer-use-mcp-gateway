# Shell の実行結果不明時の運用再開 — 設計判定

対象: #426、#415、#419、#422。maintainer の依頼で実装担当による
self-review を採用しました。既存 policy を維持する NO-GO 判定であり、
独立レビュー済みとはしません。[release scope](V2_090_RELEASE_SCOPE.ja.md) を参照。

任意の Shell は結果が失われる前にファイル、認証情報、プロセス、外部
システムに副作用を与え得ます。再接続、経過時間、プロセス終了、正常な
現在状態、本人認証だけでは、過去の副作用の有無を証明できません。
既存 operation の Indeterminate、no-replay、隔離を維持します。

| 方式 | 判定 |
| --- | --- |
| 再接続・timeout による自動解除 | NO-GO |
| 本人認証だけによる任意 Shell の解除 | NO-GO |
| プロセス終了の確認のみ | 外部副作用を否定できず不十分 |
| authoritative terminal / non-delivery proof の保全 | GO: #415 で既存の照合方式を強化 |
| 隔離中の型付き・限定的な読み取り | GO: 既存認可と scope を守る #415 の観測機能 |
| 独立性が証明された限定操作・隔離環境 | 研究候補。別設計と独立レビューが必要 |

限定 policy を将来検討する場合でも、外部副作用・権限変更・残存
プロセス・他操作との競合を評価し、本人認証、正確な operation/device/
generation binding、永続的な監査、新規 ID、古い ID の再実行拒否、
永続化失敗時の fail-closed を必須とします。purpose/HMAC は監査情報で
あり、実行結果の証拠として扱いません。

v0.9.0 では任意 Shell の包括的な隔離解除は NO-GO とします。
#415 と #419 を優先し、既存の認可・recovery・replay barrier は変更しません。
#426 に判定・レビュー方法を記録し、#422 に最終公開 gate を残します。
本書は実装・実機試験の完了を主張しません。詳細は
[V2_UNKNOWN_SHELL_CONTINUATION_REVIEW.md](V2_UNKNOWN_SHELL_CONTINUATION_REVIEW.md) を参照。
