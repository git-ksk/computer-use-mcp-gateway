# V2 GUI semantic capabilities

> この日本語版は [`V2_GUI_SEMANTIC_CAPABILITIES.md`](V2_GUI_SEMANTIC_CAPABILITIES.md) の翻訳です。**英語版を canonical（正典）とし、解釈に差がある場合は英語版を優先します。**

## 目的

V2 は、設定された Computer Use backend の MCP tool 名を CUMG product contract の一部にはしません。安定した境界は backend-neutral な semantic vocabulary です。

```text
northbound MCP tool
  -> exact DeviceCapability
  -> typed DeviceCommand / DeviceResult
  -> ComputerUseBackendAdapter
  -> backend-specific operation
```

Cua は最初の GUI backend ですが、Cua tool 名、AX role、session helper、provider payload は `CuaMcpAdapter` で終端します。別 backend は Cua API を複製せずに同じ CUMG semantics を実装できます。

これは portable な「最小共通分母」ルールではありません。CUMG は一部 backend のみが実装する semantic capability を定義できます。Agent は現在利用可能な exact `DeviceCapability` set を advertise し、northbound discovery はその advertisement と、認証済み principal に対する exact device-capability policy の intersection のみを公開します。

## Desktop semantic surface

V2 Desktop surface には、既存 runtime capability に加えて desktop parity extension が含まれます。

| Northbound tool | `DeviceCapability` | Contract |
|---|---|---|
| `list_apps` | `ListApplications` | bounded application observation |
| `get_screen_size` | `ScreenGeometry` | physical/logical display geometry |
| `screenshot` | `Screenshot` | bounded desktop PNG; contextual desktop use には explicit scope expansion が必要 |
| `click` | `PointerClick` | typed coordinate click または bounded semantic action を持つ same-context element ref |
| `drag` | `PointerDrag` | typed endpoint、button/modifier、bounded duration/step |
| `type_text` | `TypeText` | same-context element-ref targeting と explicit delivery を含む bounded text |
| `list_windows` | `ListWindows` | bounded backend-neutral top-level window record |
| `launch_application` | `LaunchApplication` | opaque identifier/name と bounded target による起動 |
| `inspect_window` | `InspectWindow` | bounded normalized UI snapshot; CUMG scoped ref を mint |
| `verify_ui_state` | `VerifyUiState` | bounded predicate; `unknown` を success とみなさない |
| `terminate_application` | `TerminateApplication` | exact process termination; dangerous capability。v0.7 northboundではPIDに加えてbounded `application` recovery identityが必須だが、Agent commandはPID-onlyのまま |
| `activate_window` | `ActivateWindow` | verification evidence を伴う process または exact window の activate |
| `set_window_frame` | `SetWindowFrame` | exact top-level window geometry を set + verify |
| `invoke_menu` | `InvokeMenu` | raw backend selector を使わない bounded semantic menu path |
| `keyboard_input` | `KeyboardInput` | same-context element-ref targeting を含む bounded semantic key/modifier |
| `scroll` | `Scroll` | explicit target に対する bounded direction/granularity/amount |
| `clipboard_read` | `ClipboardRead` | bounded type と optional privacy-sensitive text |
| `clipboard_write` | `ClipboardWrite` | bounded plain-text replacement |
| `get_pointer_position` | `PointerPosition` | real desktop pointer observation |
| `move_pointer` | `MovePointer` | typed desktop coordinate 上の real pointer movement |
| `set_ui_value` | `SetUiValue` | CUMG-minted element ref 経由の bounded value 設定 |
| `capture_region` | `CaptureRegion` | hidden zoom state を持たない bounded window-local capture |
| `expand_interaction_scope` | `DesktopScope` | explicit monotonic window-to-desktop scope expansion |

`open_interaction_context` と `close_interaction_context` は device capability ではなく workflow control です。bounded CUMG workflow state を作成・無効化しますが、context ID を持っているだけでは device operation は認可されません。

process、shell、bounded filesystem tool は独立した non-GUI V2 capability のままです。Browser と file-transfer parity はこの Desktop phase とは分離されています。

process/shell の policy failure は stable かつ coarse な code のみで Hub/Agent boundary を通過します。`environment_key_denied`、`invalid_environment`、`too_many_environment_entries` に加え、`working_directory_denied`、`working_directory_invalid`、`invalid_timeout`、`invalid_program`、`program_denied`、`too_many_arguments`、`process_spawn_failed` を northbound remediation reason として返せます。Shell も wrapped process error の safe category を保持します。path、program/argv、environment key/value、raw OS error は返さず、unknown/internal executor failure は引き続き coarse かつ fail closed です。この reviewed wire-contract addition により live control schema は version 9 とし、persisted registry / grant-ledger schema は独立 versioning のままです。

## Capability advertisement と discovery

`CapabilityAdvertisement` は backend portability boundary です。`tools/list` は次の exact intersection です。

```text
principal/device policy allow
AND
current live Agent CapabilityAdvertisement
```

Agent が offline の場合は live advertisement がないため、semantic device tool は公開されません。reconnect によって新しい device generation または capability revision になる場合があります。stateful request は両方に対して fence されるため、discovery/dispatch race は fail closed します。

control schema は version 9、capability-advertisement schema は version 5 です。capability schema v5 は fresh authenticated generation 後の signed / payload-free reconciliation-report frame を coordinated boundary として追加します。Hub と Agent の control-schema mismatch は fail closed し、別 version の capability advertisement も曖昧な rolling-upgrade compatibility と解釈せず拒否します。

## Interaction context と backend lifecycle

`InteractionContext` は HTTP/MCP transport session から独立した CUMG workflow state です。authenticated principal、stable device、Agent generation、capability revision に bind されます。context ID は opaque state identity であり、bearer credential や authorization token ではありません。

Cua では adapter が CUMG context ID を backend session identifier として使います。Cua 0.19.3 の backend session の default idle TTL（300秒）は CUMG InteractionContext の idle lifetime より短いため、Human Handoff 中のように Agent Computer Use が意図的に idle になる区間では、有効な CUMG context が Cua session state より長く存続できます。そのため contextual `verify_ui_state` は通常の context / Handoff admission が完了した後、`verify_state` の前に `start_session(capture_scope=auto)` を idempotent に成立させます。refresh に失敗した場合は verification を dispatch せず fail closed します。この処理は window-scoped backend lifecycle state だけを復元し、stale/closed CUMG context を復活させたり desktop scope を付与したりしません。Desktop expansion は別経路で `start_session(capture_scope=auto)` を成立させ、その後 `escalate_session` を呼びます。narrower route が失敗した後に automatic escalation は行いません。

Cua の `start_session` / `end_session` は backend lifecycle のままで、raw northbound capability ではありません。context close、expiry、generation fencing、capability-revision fencing は CUMG ref を無効化し、signed Hub-to-Agent lifecycle control を通じて backend-session cleanup を要求します。この control は `DeviceCommand`、grant、`OperationOwner`、replay identity、quarantine transition を作成しません。

scope は monotonic です。`window_scoped` context は明示的に `desktop_scoped` へ拡張できますが、その場で window scope に戻せません。拡張後の window-only command は CUMG boundary で失敗し、caller は context を閉じて新しい context を開く必要があります。これは Cua 0.19.3 session contract の refusal behavior を迂回しません。

## Scoped backend reference

raw backend snapshot/element handle を northbound action authority にしません。`inspect_window` は observation を normalize し、`ref_...` のような CUMG opaque ref を mint します。各 mapping は memory 内に保持され、次に bind されます。

```text
InteractionContext ID
device generation
capability revision
ref kind
```

`set_ui_value`、`click`、`type_text`、`keyboard_input` は同じ live context の CUMG element ref を利用できます。Hub は context/device/generation/revision/kind check 後にのみ opaque ref を resolve します。command は exact process/window target も backend に渡し、backend の element token はその window と一致しなければなりません。unknown、stale、cross-context、wrong-generation、wrong-revision、wrong-kind、provider-rejected な window/token 組み合わせは fail closed します。CUMG は mutation を auto-refresh して replay しません。

context registry と scoped-ref registry は `OperationOwner` を置き換えません。quarantine ownership と indeterminate resolution は authenticated principal に bind されたままです。

## ウィンドウ解析時の明示的なContext作成

既知の正確なウィンドウについて、`inspect_window` に
`open_context: true` を指定し、`context_id` を省略できます。
従来の bounded snapshot に加え、`context_id`、`scope: "window_scoped"`、
`device_generation`、`capability_revision` を返します。
返却されたCUMG refはそのContextでのみ使用し、利用後は明示的にcloseします。

```json
{"process_id":101,"window_id":77,"open_context":true,"include_screenshot":false}
```

従来のContext作成・解析の2回のnorthbound呼び出しを1回にまとめます。
自動探索・入力・フォーカス変更・scope拡大は行いません。
正確なlive InspectWindow権限、既存semantic/Handoff admissionを維持し、
dispatch前にgeneration/revisionをfence、ref公開前に新Contextを再検証します。
通常の失敗応答時は新Contextをcloseし、解析を再実行しません。
応答喪失でContextが残る場合も既存の主体別上限・有効期限の対象です。
結果不明の要求を無条件に再試行しないでください。

既存Context指定やContextなしの呼び出しは従来の引数・既定値・応答形式を維持します。
新フラグは任意で既存Context IDとは排他的です。旧クライアントは従来手順を利用できます。
GUIタスク全体で50%削減を証明したわけではなく、同条件タスク比較・Mac実機測定は
#433の残存受入条件です。

## 共通Context整合性

live session取得とContextのprune/fence/検証・ref公開を同じstate transactionで扱う。
失敗時も無効化済みbackend sessionのcleanupをstate lock外で行う。
Native snapshotは既存・新規Context経路とも正確な対象を検証し、
ref一括登録は全件成功または全件未登録とする。Browserの参照付き結果と
upload staging refにも同じ検証を適用する。Browser実行後の結果変換失敗は
既存operation IDを保持し、結果を取り直すために操作を再実行しない。

ref公開後の端末状態変化は起こり得るため、後続の利用時にも既存検証・
正確なcapability・session fenceを維持する。通信切断でContextが残る場合は
既存の上限・有効期限を利用し、registry単位のmaintenance loopでcaller非依存の
cleanupを進める。semantic retryは導入しない。明示キャンセルはdispatch前と実行中に確認する。
隔離TLS Hub/Agent統合試験で、解析完了後のHTTP応答喪失、Agent再接続、
新旧Contextの並行要求、新世代での主体別上限枠の全回復、隔離なしを確認した。
別の隔離Desktop境界試験で、バックエンド到達済みdragのAgent通信切断と所有者キャンセルを競合させ、再接続後もIndeterminate・隔離・再実行禁止が維持されることを確認した。Mac実機回帰は別途受入試験で検証する。

## 操作後検証のオプトイン

既存の `click` / `type_text` に任意の `post_verify` を追加する。
`expect` は既存UI predicate 1〜8件、`timeout_ms` は0〜10,000（既定5,000）、
`stable_samples` は1〜5（既定2）。正確なwindow-scoped ContextとPID/window IDを
操作から引き継ぐ。別の対象・desktop/applicationのみの対象・スクリーンショットは
この限定契約では指定できない。

操作前に両capabilityとsemantic constraintを検証し、操作完了後にも
live binding・観測認可を再検証する。各操作は既存admission・generation/revision
fence・Handoff・永続証跡を通る。汎用batch実行機構や自動retryは追加しない。

未指定時の既存action応答は不変。指定時は `action_with_post_verification` を返し、
`operation_id`、`action`、`action_completed`、`verified`、
`verification_attempted`、`verification_operation_id`（未試行時null）、
`verification`、`retry_safe: false` で状態を区別する。
試行IDはdispatch保証ではない。操作完了後に検証不能・unknown・unsatisfiedと
なっても完了済み操作の状態は変えない。安定した必要サンプル数と全predicateの
satisfiedが揃った場合だけverifiedをtrueとする。不整合な成功はunknownとする。
操作失敗・Indeterminate時には検証を開始しない。応答喪失時は元のoperation IDを
`get_operation` で確認し、必要なら別の読取専用検証を行い、操作を再実行しない。

MCP呼出しは2回から1回になるが、端末操作は別々に認可される2回のまま。
排他的transactionではなく、他の認可済み操作や人の操作が介在し得る。
観測した状態は操作との因果関係の証明ではない。実機性能比較と回帰受入は残作業。

## UI差分取得（オプトイン）

正確なwindow-scoped Contextのテキストのみ・queryなしの解析で、
`include_screenshot: false, delta: {}` を指定して基準snapshotを作る。
`open_context: true` とも併用できる。次の同一対象・同一boundsの解析は
既存context IDと `delta: {"base_snapshot_ref": "<直近snapshot ref>"}`
を指定する。空のdelta objectで完全再同期できる。

応答は `window_snapshot`（`delta_status: "full"` とContext情報付き）か
`window_snapshot_delta`。差分は基準・新snapshot ref、全要素の新しい
`element_refs`、`parent_indices`、変更行 `changes`（index/element）を返す。
クライアントは基準・対象を照合し、変更行を置換後、全要素のrefを新refに
置換し、parent indexから新しいparent refを復元する（nullは親なし）。
indexは配列復元用であり操作権限ではない。

基準不一致・欠落・期限切れ・別Context、対象/取得bounds/要素数の変更、
不完全なsnapshot、差分が完全応答より小さくない場合は完全取得に戻る。
通常・compactに関わらず、native contextual inspectionをHubのlive session inboxへ
受付けた時点で、同一Contextの旧native snapshot/element refを廃棄する。
解析が失敗してもprovider tokenが変化した可能性があるため復活させない。
最新受付の解析だけが新refのbatchを公開でき、未変更要素も新refを使う。
応答喪失・superseded時は読取専用の完全再同期を行う。

キャッシュは1 Contextにつき1基準、northbound service全体128基準まで。
各基準は最大512要素の鍵付きHMAC digestとsnapshot照合ID 1件のみを保持し、
旧element ref、raw UI文字列、画像、provider tokenを追加保持せず永続化もしない。
Context close/expiry/generation/revision失効/scope expansionで削除。
上限時は追加基準を拒否するが通常解析は利用可能。backend側は全取得のまま。

模擬12要素のJSON本文実測：完全2,972 bytes、変更なし883 bytes（70.3%減）、
1要素変更1,127 bytes（62.1%減）。HTTP/TLS通信量や実機全体遅延の実測ではない。

## 共通native refの対象制約

通常・compact両方のsnapshot/element refは既存ScopedBackendRefRegistryで
context/device/generation/capability revision/kindに加え、取得元のexact PID/window IDに
束縛する。click/type_text/keyboard_input/set_ui_valueの全native element consumerが
同じresolve_windowを通り、対象不一致をbackend呼出し前に拒否する。
対象なしのgeneric mint/resolve/consumeではnative refを操作できない。
desktop scopeへの拡張時はcompactだけでなく全native refを廃棄する。
browser staging等のcarrier refとbrowser document lifecycleは固有制約を維持しつつ、
同じcontextual inbox受付境界に統合する。
早期解決したprovider tokenだけでは受付けず、元のpublic refを保持して
共通の最終受付で再検証する。

## Contextual inbox受付の順序制御

認可・Handoff admission後、既存interaction state guard内で所有者・scope・期限を
再検証し、native element commandは元refとexact target・確定commandを照合する。
Hub live session lock内でgeneration/revisionを確認して既存inboxへnonblocking挿入する。
inbox満杯・live lock競合時はbusyを返し、guard内で容量待ち・provider I/O・
永続settlement待ちを行わない。通常のHub admission・grant・実行キュー・
cancel・quarantineは既存基盤を使う。

native解析の受付時に旧refを失効させ、最新受付の解析IDのみ公開を許可する。
旧V2 clientの通常解析も同じ制約で、wire shapeは不変だが参照寿命は厳格化される。
inboxへの挿入自体に失敗した場合は廃棄しない。挿入後にHub側の永続admissionが
拒否しても旧refを復活させない。scope expansion受付中は新規Context操作を拒否し、
live bindingで成功結果を確認した場合のみdesktop scopeを公開する。
失敗・応答喪失時はContextをcloseして新規openし、暗黙の再試行は行わない。

これはinbox受付の順序であり、物理UIのtransactionではない。
受付済み操作は既存の実行・復旧契約に従い、closeはcancelではない。
browserも同じresolverで認可前とinbox受付直前に再解決し、認可済みcommandとの
一致を確認する。受付成功時のみ単回upload/continuation refを消費し、対象tabの
旧page/dialog refを操作種別に応じて廃棄する。通常の文書観測はdialog refを保持し、
dialog観測はpage refを保持する。後続mutationは両方廃棄。最新受付以外の観測公開は
拒否する。prepare/bindは現時点ではContext内の以前のbrowser bindingを廃棄する
保守的な契約とする（1 bindの複数tabは維持、独立windowは別Context）。
wire shapeは不変だが参照寿命の変更なので旧client/実機互換性の受入が必要。

Context closeは新規northbound権限を直ちに失効させるが、cancelではない。
既存Hub inboxで先行Execute要求の後にcleanup controlを受け付け、
同一Contextの永続pending command（native/browser/upload stagingを含む）が
全てsettleするまでbackend session endを保留する。
Hubは既存実行レーンのidle境界でcleanupを1件送信し、双方が可能ならsemantic dispatchと
交互に選択する。別Contextのqueue全件完了は要求しない。promote済みsemantic operationは
cleanup ACKまで永続ActiveNotDispatchedを維持し、dispatch前cancelが可能。別queue/grantなし。
Agentはblocking staging I/Oを含むcleanup workerを1つだけ実行し、署名付きheartbeat/control
loopを維持する。semantic dispatchの重複とidle必須Handoff controlは拒否する。
stream終了時はworkerをjoinしてから再接続・停止し、旧sessionへの成功ACKを捏造しない。
Hub/Agentのpaired upgrade/rollbackを要求し、混在versionが順序契約に違反する場合は
並行実行せず拒否する。再認証・checkpoint rolloverもcleanup waiterをdrainするが、既存のsession寿命・
通信障害境界に従う。live sessionあたりcleanup waiter上限128。
過負荷・要求喪失・通信切断時はcleanup完了とみなさず、ACK確認時のみ
backend_session_endedをtrueとする。semantic commandを再試行しない。
Handoffのobserved selectionはremote admission前、admitted selectionは応答後に
既存northbound context guard内で公開する。後者は同一generation/revision、owner、
有効期限、scopeを再検証する。close/expiry/generation/revision fenceとscope expansion
受付前に選択を失効させ、受付失敗時も保守的に再選択を要求する。遅延allowは終了Contextの
選択を復活させず、新しい別Contextの選択を上書きしない。remote admission中にguardを保持しない。
本番Agent-owned operator controlは非同期Hub preflight/inbox容量待ちの後、既存selection mutex内で
exact authority・opaque handle・有効期限を再検証して同期的にinbox挿入する。
live generation/revisionも一致が必要。境界前のclose/差し替えはepochを進めず拒否し、
既に挿入済みの要求は通常の実行とAgent最終認可に従う。retirementはcancel/quarantine解除に使わない。
旧managed-runtime bridgeは受入専用であり、この分散順序保証の証拠ではない。

終了したContextのcleanup intentは既存northbound registryで保持し、
HTTP要求の寿命に依存させない。受付はnonblocking、明示closeのACK待ちは最大30秒。
期限切れ処理はbackend I/Oを待たず、明示closeもregistry lock外でwatch receiverを待つ。
Context操作とregistry maintenance loopでACKを回収し、送信前の容量拒否は再受付する。
通信断・失敗ACKは同一generationでは未確認のまま保持する。
新しい認証済みgenerationでは、同一の終了済みContext IDに限定して冪等なendを再受付可能。
Hub inbox挿入時にgenerationを確認し、別Contextの権限を復活させない。
固定Cua 0.19.3のsession.rsではend hookをdeduplicateし、
session_tools.rsのend_sessionは指定labelのinactiveを返すことを確認済み
（固定commit a1672e7b11951275ecfba3384264d4530185d0db）。
Cua adapterはMCP tool errorがなくても、返却されたsessionが指定IDと一致し、
activeがfalseの場合にのみ成功と判定する。欠落・不正・active・別sessionの
結果は未確認として扱う。
stateful adapterには同じ冪等なlifecycle契約を要求する。
Agentの既存generation staging cleanupを維持し、世代変更だけで成功とはみなさず、
署名付き成功ACKでのみ容量を解放する。semantic operationの再実行・quarantine解除は行わない。
active/retired Context合計128件で新規Contextを拒否し、retired ID衝突も拒否する。
process-localのfail-closed上限であり、永続化による回復ではない。
初回Context作成時にregistry単位のmaintenance loopを1つ開始し、Context/retiredが
存在する間は1秒間隔で確認、空またはregistry破棄時に停止する。
競合中のregistry/persistent lockは待たず、expiry・generation fencing・既存の
bounded lifecycle control・ACK回収を後続MCP要求なしでも進める。
Contextごとのtask、新規queue、永続化、強制再接続、semantic replayは追加しない。
未確認が続く場合はlocal cleanup warningとprovider/stagingの健全性を調査し、
先行作業のsettleとHandoff idleを確認して既存のAgent service-manager回復で
新しい認証済みgenerationを取得する。義務破棄目的のHub再起動やquarantine解除は禁止。
回復失敗時は拒否を維持して原因を調査する。process再起動時は既存provider TTLと
staging起動時回収に依存する。認証済みAgent sessionの既定寿命は1時間であり、
通常の再認証も新世代retryの機会となる。

受入証拠：offline close futureをlocal retirement後・inbox挿入前に中断し、
caller非依存のexpiry・ACK回収を確認。隔離HTTP/TLS Hub/Agent E2Eでは
provider cleanup待ち中のHTTP caller喪失、別context受付、失効ref拒否、
後続northbound要求なしの再接続後回収を確認。5秒のfixture heartbeat timeoutを
500ms以上超えるprovider cleanup停止でも同じAgent generationを維持し、semantic workの
永続未送信・dispatch前cancel・cleanup後の後続実行を確認。Handoff allowの遅延応答は
close済み選択を復活させず新Contextのopaque handleを上書きしない。scope expansionも
両selectionを失効させる。cleanup中のstream喪失ではworker join後に再接続し、ACK喪失の
終了済みidentityを新generationで再回収することを確認。inbox満杯状態で本番operator controlを
容量待ちにし、admitted/observed selectionのclose・差し替え・期限切れ・generation/revision変更で
挿入とepoch更新を拒否、正常選択は挿入することを確認（実Human介入試験ではない）。
128件飽和fixtureはpositive ACKでのみ
容量を解放し、100回のupload/download staging反復はrecord数・private directoryを
ゼロに戻した。実MacのCua 0.19.3既存MCP socketへのlifecycle-only probeで32/32の
exact inactive end、終了label拒否、冪等な再end、別session非干渉を確認。
desktop action・本番Gateway更新なし。別の隔離direct-mode Cua 0.19.3プロセスで
32 warmup後512/2048反復を実測し、exact end・終了label拒否・冪等再end・別session非干渉を確認。
2048回は8.77秒、4call/cycle中央値1.62ms/p95 15.01ms。RSSはwarmup後30,448KiB、
256回499,888、1024回528,672、2048回532,240、2秒idle後532,256KiB。
512回の別試験は404,832KiB。大きな初期増加と終盤鈍化は長期daemon RSSの上限や
特定leakの証明ではない。#412でprovider互換性・memory診断を追跡。
追加受入では実staging brokerを子processで起動し、upload 1件・partial download 1件・
finalized download 1件を残して強制終了（Dropなし）。新broker起動で全件・directoryを回収、
旧upload/pending handle拒否、別sentinel保持、新generation staging成功を確認。
小さなfixtureの起動時回収時間は2.8085ms（1観測、SLAではない）。
隔離Cua 0.19.3 direct-modeに限りCUA_DRIVER_RS_SESSION_IDLE_TTL_SECS=3
（既定300秒、SDK runtime.rsのsweepは30秒）で実測し、未使用labelは34.05秒後に拒否、
別sentinelは31回のstate queryで維持。短縮TTLの実timer確認であり、既定daemon TTLや
Agent/daemon全体crash後のprovider回収証明ではない。
HTTP/TLS Desktop E2Eは36roundでbaseline/mixed順を交互にし、各roundは別Context観測・
通常観測・closeを実行、warmup 4roundを除外。各16sampleの通常観測中央値134.809ms/
最大145.327ms、close同時実行中央値140.691ms/最大154.327ms、36/36 positive ACK、
generation変更・quarantineなし。同一candidateのmock測定であり、新旧比較や実機p95/p99ではない。
追加#437実測では既存Cua 0.19.3 daemonに新規random labelのみ作成し、所有MCP proxyを
SIGKILL。1秒後もexplicit context labelはactiveで、別proxyからexact end・終了label拒否・
冪等再end・別session非干渉を確認。別のSIGKILL試験では放置labelに触れず335.077秒後に
拒否を確認し、別sentinelは66回のstate queryで維持。TTL設定変更なし（参照可能なdaemon
process listingにoverrideなし）。稼働設定で観測時点までの回収を確認したもので、
正確な失効時刻やdaemon/Hub/Agent全process crash後の全provider resource解放を証明しない。

別の隔離direct-mode paced試験は32 warmup・512回（4call/cycle、最小250ms間隔、
171.939秒）で全exact end・終了label拒否・冪等再end・別sentinel非干渉に合格。
RSS KiBはwarmup後30,592、64回117,680、128回121,872、512回122,016、
5秒idle後122,016。cycle中央値3.598ms/p95 7.977ms（待機時間除外）。
burst試験とは負荷条件が異なり、RSS原因の特定や数日daemon soakの証拠ではない。

HTTP/TLS Desktop E2Eに実northbound browser bind/inspect・upload staging・download
finalization・署名付きcloseをCua-shaped fixtureで追加。終了upload/completed downloadの
directory回収、旧Context/scoped upload ref拒否、別Contextのstaged file保持とassignment成功を確認。
実機browser transfer統合（画面lock中）、全process crash後のprovider resource受入、
長期daemon RSS、実機混合負荷の同条件throughputは残り。#412/#432/#436と#357で整合を取る。
production daemon再起動・GUI操作・権限変更なし。


## 端末内の共通観測失効

Hubがprocess-localで単調増加するobservation epochを保持する。
直接Hub・managed-job/Playwright等の特殊経路も含む全semantic inbox producerが共有し、
既存DeviceCommandのread-only分類に従って変更可能な要求を受付時に失効対象とする。
scope expansion・private upload stagingは局所lifecycleを維持。
Agent-owned Handoffのstatus/admission以外の制御要求もepochを進める。
これは保守的な受付fenceであり、物理mutationが起きたという証拠ではない。

通常producerはlive-session lock外でinbox容量をreserveし、contextual producerは
既存interaction guard内でnonblocking reserveを使う。session照合・guarded commandの
expected epoch照合・epoch更新・挿入を同じlive-session lockで順序付ける。
満杯や古いfenceの拒否ではepochを進めない。受付後の永続admission拒否・実行失敗でも
復活させない。追加provider呼出し・永続化・実行レーンは不要。
northboundは観測公開/最終受付前にepochを同期し、受付成功時は実際の挿入epochを使う。
公開と別producerの変更が並行する場合、直後に失効したrefが応答に含まれ得るが、
そのrefは次のguarded inbox受付を通過できない。

同じHubを共有するservice間のnative snapshot/element、browser page/dialog/continuation、
未公開観測IDを廃棄し、Context・provider照合付きtarget/tab locator・無関係な転送carrier・
比較専用delta digestは保持。要素権限には新しい観測が必要。
再解析回数・registry/lock費用は#432実測条件とする。

物理状態のtransactionではなく、既に動作中のmanaged processや外部applicationの
非同期変化を監視するものではない。外部Human変化・Hub inbox外の受入専用legacy
Handoff bridgeはprovider検証・既存権限fenceを維持する。
Agent-owned Handoffの実際のphase transition、cancel/reconnect、mixed-version、
cleanup要求喪失、実機browser/transfer回帰は引き続き受入条件。
wire/永続schemaの変更はない。

## 共通UI検証契約

通常の `verify_ui_state`・`post_verify`・Agent/Hub側Handoffの判定は、
要求から導出する同じ `UiVerificationContract` を参照する。要求したpredicate数・
サンプル下限・スクリーンショット有無を照合する。aggregate satisfiedでも、
stableでない、サンプル不足、個別predicateがsatisfiedでない場合はunknownに正規化する。
不正な結果形状は拒否し、Handoffの成功報告には使用しない。
Agentのadapter共通実行経路で証跡とHandoff報告より前に判定し、Hubも旧Agentからの
結果を公開・Hub側報告より前に同じ契約で検証する。旧Agent自身のHandoff判定を
新Hubから修正することはできないため、paired upgrade/rollback受入を維持する。
操作済みのmutationを取り消したり、再実行したりする仕組みではない。

## Backend-neutral UI と coordinate model

`InspectWindow` は AX/UIA/AT-SPI tree をそのまま転送しません。adapter は backend field を `UiRect`、`WindowInfo`、`UiElement`、semantic `UiRole` など bounded CUMG data に縮約します。unknown provider-specific role は backend vocabulary を外に漏らさず `other` に normalize します。

`ListWindows` はすべての provider record を検証しますが、V2 window contract で target にできない zero-area helper/agent window は省略します。exact window target と snapshot は引き続き strictly positive geometry を要求し、malformed non-geometry field も fail closed します。

Desktop action は `DesktopPhysical`、`WindowPhysical`、scoped native element target、`InputTarget`、`ScrollTarget` など typed coordinate/target を使います。element target は Cua の `element_token`、`element_index`、`snapshot_id` を northbound に公開しません。CUMG は Cua の hidden `from_zoom` coordinate state も公開しません。

`CaptureRegion` は window-local です。explicit expansion 後の desktop observation は contextual desktop screenshot path を使います。

semantic command が許可する場合、background delivery を最初の選択肢とします。backend safety refusal は authoritative のままです。たとえば、同じ PID に複数の eligible window があり exact delivery を証明できないとき、Cua は process-scoped background key を拒否できます。CUMG がそれを黙って foreground action に変換することはありません。

execution-safety classification では、semantic command 自体が read-only かどうかを定義します。mutating command を dispatch した後の generic backend error、response loss、malformed/unprovable completion は terminal failure evidence ではありません。adapter/Agent はこの uncertainty を `BackendOutcomeIndeterminate` と分類し、Hub は reason `BackendOutcomeUnproven` を持つ durable `Indeterminate` として永続化します。affected desktop に queue 済みの work は cancel され、explicit かつ persistence-gated な resolution が完了するまで device は quarantine されます。explicitly read-only command で同等の event が起きた場合は definite backend error のまま扱える場合があります。reviewed semantic refusal は typed refusal code を維持します。ambiguous な mutating operation は automatic retry / replay しません。

## Bounded carrier と privacy

通常の signed Hub/Agent application message は 64 KiB bound のままです。explicitly bounded large observation result では、reviewed large-result carrier allowance を使います。対象は screenshot、UI snapshot、clipboard observation、region capture です。image payload、UI element count、dimension、label、query、menu path、modifier、text、その他の argument/result には引き続き explicit limit があります。

clipboard plain text は 1 MiB が上限です。clipboard content は telemetry ではなく user data です。text 自体が不要なら operator は type-only observation を優先してください。

## Browser と data-transfer boundary

Browser semantic parity は、raw Cua/CDP method を公開せず、backend-neutral inspect/bind、navigate、click、type、dialog、upload、download、pointer contract として別途実装されています。

upload は local-data exfiltration boundary であり、任意の local path ではなく CUMG-issued file ref を使う必要があります。download は local-write boundary であり、destination、size、overwrite behavior を独立して bind する必要があります。これらの capability は Desktop PR の scope とは分離されています。

operator configuration、diagnostic、update check、recording、test/replay control は、通常の user-facing northbound MCP surface ではなく operator plane に置きます。

## Security invariant は不変

semantic extension は authoritative V2 safety model を維持します。

- authentication は capability authorization より前に `AuthenticatedClientPrincipal` へ縮約されます。
- authorization は exact `principal -> stable device -> DeviceCapability` のままです。
- generation fencing と capability-revision fencing は authoritative のままです。
- southbound execution は bearer/proxy credential を転送するのではなく、短命な exact grant を使います。
- effect を証明できない mutating cancellation/timeout は indeterminate のままとなり device を quarantine します。
- ambiguous operation を automatic replay しません。
- desktop escalation は explicit のみです。
- raw Cua passthrough は禁止したままです。
- backend-specific credential、tool 名、ref、payload contract は adapter で終端します。

Cua 0.19.3 全体の disposition は [`V2_CUA_PARITY_MATRIX.ja.md`](V2_CUA_PARITY_MATRIX.ja.md) を参照してください。stateful workflow rule は [`V2_INTERACTION_CONTEXT.md`](V2_INTERACTION_CONTEXT.md) で定義しています。
