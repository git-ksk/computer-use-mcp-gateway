# V2 single-Mac production profile

この profile は、信頼済みのログイン中 macOS 開発端末 1 台で V2 Hub、external grant signer、Agent、Cua backend を同居させる構成です。Linux/systemd deployment を置き換えるものではなく、CUMG の network trust boundary も広げません。

## Security boundary

review 済み構成は次です。

```text
reviewed proxy/tunnel
        |
127.0.0.1 northbound MCP
        |
V2 Hub (LaunchAgent, loopback Hub transport)
        |
private Unix socket
        |
external grant signer (LaunchAgent)

V2 Agent (logged-in user LaunchAgent)
        |
Cua Driver (pinned version)
```

Hub transport と MCP listener は loopback-only です。public TLS / origin policy は reviewed proxy/tunnel が引き続き担当します。Hub configuration には grant private-key path/material を渡さず、Hub が受け取るのは external signer が発行した署名済み exact-capability grant だけです。この profile に in-process fallback はありません。ただし各 LaunchAgent は同じ logged-in macOS user で動くため、これは process/configuration separation であり、侵害された same-user Hub process に対する OS 強制の key-custody boundary ではありません。別 signer user を使う Linux/systemd profile の方が強い custody boundary です。

secret と durable state は repository 外の以下に置きます。

```text
~/Library/Application Support/computer-use-mcp-gateway/
```

state、secret、trust material、rollback asset を含む directory は owner-private (`0700`) とします。signer runtime directory は macOS の Unix-domain socket path 長制限に十分余裕を持たせるため、短い `~/Library/Caches/cumg-v2/` に分離し、ここも `0700` とします。secret file は `0600` とします。secret value を plist、runtime manifest、command output、Issue log に入れてはいけません。この state と exact paired runtime の coherent backup/restore は [`V2_BACKUP_RESTORE.ja.md`](V2_BACKUP_RESTORE.ja.md) に従い、live directory の単純copyを application-consistent backup とみなしません。

## Reviewed LaunchAgents

Template は `packaging/launchd/single-mac/` にあります。

- `com.github.git-ksk.cumg-v2-grant-signer.plist`
- `com.github.git-ksk.cumg-v2-hub.plist`
- `com.github.git-ksk.cumg-v2-agent.plist`

`@HOME@`、`@ROOT@`、`@RUN_ROOT@`、`@BINARY_DIR@`、`@HANDOFF_CONTROL_SOCKET@`、`@HANDOFF_RUNTIME_COMMAND@`、`@HANDOFF_RUNTIME_SCRIPT@`、`@HANDOFF_RUNTIME_ENV_FILE@` を置換し、明示的な `REPLACE_*` を deployment の reviewed resource URI、trusted-proxy identity、stable device ID に置換します。Hub template が持つ Handoff 機能は private operator-control relay のみで、canonical Handoff runtime / WebRTC / capture / Human input / private transport env は Agent template が所有します。single-Mac profile は意図的に loopback-only なので、Hub/MCP bind を public address に変更してはいけません。

signer を load する前に runtime directory を作成します。

```bash
ROOT="$HOME/Library/Application Support/computer-use-mcp-gateway"
RUN_ROOT="$HOME/Library/Caches/cumg-v2"
install -d -m 700 "$RUN_ROOT"
```

起動順は signer -> Hub -> Agent です。Cua と Agent-owned Handoff の capture/input は操作対象端末の macOS TCC attribution を必要とするため、Agent は logged-in user session の LaunchAgent として動かします。

signer policy example は意図的に最小です。review 済み northbound policy が必要とする exact `DeviceCapability` だけを追加してください。wildcard capability も signer fallback もありません。

## Single mutating authority

物理 desktop / Cua backend 1つを local mutation-authority domain 1つとして扱います。standard single-Mac profile は owner state を `@ROOT@/mutation-authority`（通常 `~/Library/Application Support/computer-use-mcp-gateway/mutation-authority`）に置き、その backend に到達できる supported control plane すべてへ同じ directory を渡します。state が保持するのは closed owner role (`v1` / `v2`) と単調増加 epoch だけです。effectful backend call と authority transition は private OS file lock で直列化します。process が死ねば一時 lock は kernel により解放されますが、durable owner role は自動移譲されません。

V1 の direct-Cua startup は、policy が effectful tool を1つでも公開し得る場合 `CUMG_MUTATION_AUTHORITY_DIR` を必須とします。V2 も Cua または Agent-owned Human Handoff input を構成する場合に同じ directory を必須とします。non-owner でも observe-class Cua call は diagnostics 用に利用できますが、effectful call は durable owner でない限り backend dispatch 前に拒否されます。Human Handoff の begin/recovery も V2 owner gate を通るため、Human input が Cua-side fence を迂回することもありません。

authority change は `v2_maint mutation-authority-switch` による明示的 CAS transition だけです。live mutation と同じ exclusive lock を使い、current owner 不一致、durable V2 quarantine 存在、lock 保持中に Agent-owned Handoff が idle と証明できない場合は拒否します。quarantine resolve、operation replay、process liveness からの owner 推測は行いません。`v2_doctor` は privacy-bounded な current owner / epoch を表示します。

legacy -> V2 の supported cutover は次です。

1. 同じ backend に対して旧 unfenced Legacy Gateway と V2 Agent が同時に loaded ならそこで停止します。upgrade preflight は `legacy_gateway_unfenced` を返し、writer の自動停止や安全な retire の推測は行いません。
2. 旧 Legacy Gateway を先に retire するか、同じ authority directory を使う authority-aware V1 へ更新します。legacy writer を残す必要がある場合は domain を `owner=v1` で初期化します。
3. V2 quarantine が空で Handoff が idle であることを証明してから、明示的な `v1 -> v2` CAS switch を実行します。以後 authority-aware V1 を read-only diagnostics 用に loaded のまま残しても、effectful Cua call は dispatch 前に拒否されます。不要なら unload して構いません。
4. authority-aware V1 へ rollback する場合は、V1 mutation を有効にする前に逆向きの `v2 -> v1` switch を明示的に行います。旧 unfenced Legacy Gateway を V2 と同時に再起動してはいけません。

pre-authority の V2-only installation だけは狭い automatic migration lane を持ちます。通常 preflight で Legacy Gateway が loaded でないことを証明した後、reviewed upgrade helper が V2 を停止し、新しい private authority domain を `owner=v2` で作成して Agent configuration を追加し、その後 restart します。参照されていない既存 authority directory がある場合は採用せず拒否します。

## Safe runtime upgrade

`scripts/v2-single-mac-upgrade.sh` は導入済み single-Mac profile 用の reviewed upgrade helper です。normal operator path は verified artifact 内の helper を `v2_launchd_maintenance_job.py run-upgrade --artifact-bundle <bundle>` で実行し、CUMG/Handoff source checkout を必要としません。artifact mode は durable maintenance transaction / service drain 前に exact CUMG/Handoff pair と inner runtime payload を検証します。maintainer-only source mode では CUMG checkout が clean `main == origin/main`、review 済み Handoff checkout が clean `main == origin/main` かつ exact `CUMG_V2_EXPECTED_HANDOFF_COMMIT` であることも要求します。両 mode とも live quarantine、Handoff active/recovery/faulted、必須 state/service 不在、Cua/signing input 不足では replacement 前に拒否します。

exact target の `runtime-<cumg>-<handoff>` generation がすでに存在する場合、helper はそれを上書きしたり in-place repair したりしません。owner-private path、exact source commit pair、manifest schema と完全な file set、記録済み SHA-256 の全一致、symlink 不在、必須 runtime import/dependency、Handoff helper の stable code signature をすべて検証できた場合に限り、その既存 generation を再利用できます。1つでも不一致なら service shutdown 前に拒否します。failure cleanup が削除できるのは現在の invocation が新規作成した generation だけで、既存の verified generation は削除しません。この bounded reuse path は、generation staging だけが先に完了した状態から paired binary/manifest cutover を再開するためのもので、state edit、replay、quarantine 変更を許可するものではありません。

既知の single-Mac Hub/Agent launchd label family は相互排他です。Hub label が2つ、Agent label が2つ、または異なる既知 family の Hub と Agent が同時に loaded なら preflight で拒否します。reviewed cutover では configured service を drain/unload した後、restart 前に alternate の既知 Hub/Agent label を bootout + disable します。rollback/forensics 用 plist は削除せず保持し、この guard は quarantine/replay state を変更しません。

オンライン recovery の Secure Enclave helper も bounded one-shot subprocess です。`v2_recover` は helper 完了を最大60秒に制限し、LocalAuthentication が応答しない場合は helper を kill/reap して `recovery_helper_timeout` を返します。user deny/cancel は `recovery_user_presence_denied`、明確な LocalAuthentication unavailable は `recovery_helper_auth_unavailable` と区別します。いずれも authorization を publish せず quarantine を変更しません。timeout/cancel 後の再試行では `v2_recover status` で current challenge を再検証し、fresh な明示操作として実行してください。timeout から recovery decision を推論してはいけません。


normal reviewed install/upgrade path は [`V2_RELEASE_ARTIFACTS.ja.md`](V2_RELEASE_ARTIFACTS.ja.md) の artifact-backed path です。historical source build は maintainer-only として残し、引き続き bounded にします。`CUMG_V2_CARGO_BUILD_JOBS` は default `2`、許可範囲は `1..8`、`CUMG_V2_MIN_BUILD_FREE_MIB` は default `6144` です。preflight は probe file を作らず free space を読み、floor 未満なら maintenance transaction、service drain、mutation-authority migration、install より前に拒否します。preflight 後の Cargo build で `ENOSPC` / `No space left on device` が発生した場合は `build_storage_exhausted` として記録し、installed runtime と mutation authority を変更する前に終了します。capacity recovery のために Git WIP / untracked file を自動削除することはありません。

preflight 成功後の実 upgrade は owner-private な `v2/maintenance/upgrade-transaction.json` を atomic replace で更新します。この record は operational evidence だけであり、quarantine clear、upgrade resume/retry、mutation authority transfer、rollback restore、desktop work replay の authority にはなりません。exact CUMG/Handoff source commit、current phase、bounded status、target runtime generation、rollback bundle identity、mutation-authority owner/epoch、explicit completion gate を記録します。`completed` は runtime manifest verification、safe launchd topology、V2 mutation authority、quarantine=0、paired Handoff runtime、service restart、healthy `v2_doctor`、rollback 作成、cleanup がすべて記録された場合だけ成立します。

MCP/client 側が途中で disconnect / timeout した場合、手作業で state を掘らず durable record を確認します。

```bash
v2_maint upgrade-status
```

`in_progress` は「最後の durable phase がここ」という意味だけで、別の upgrade を開始してよいという意味ではありません。`scripts/v2_launchd_maintenance_job.py inspect` で one-shot launchd job を確認し、active なら同じ invocation をそのまま完了させます。job が inactive なのに transaction が `in_progress` のままなら incomplete として扱い、新規 run の前に inspection が必要です。`failed_before_install` は install boundary 前の失敗、`failed_closed_after_stop` は service が意図的に停止状態かもしれないため記録済み rollback asset を確認してから recovery、`operator_action_required` は restore/cleanup/status update 後に自動でclean conclusionを証明できなかった状態です。新しい transaction は `in_progress` / `failed_closed_after_stop` / `operator_action_required` record を上書きしません。

single-Mac maintenance は明示的な one-shot に限定します。upgrade/recovery command に `launchctl submit` を使ってはいけません。underspecified な submitted job では launchd が persistence/relaunch behavior を推論する場合があります。upgrade helper の reviewed launchd wrapper は `scripts/v2_launchd_maintenance_job.py run-upgrade` です。owner-private な temporary plist に `RunAtLoad=true` / `KeepAlive=false` を明記し、upgrade helper が必要とする closed な non-secret environment allowlist だけを渡します。upgrade が non-zero で終了した場合も launchd の `runs` が1を超えないことを検証し、return 前に必ず job を bootout して temporary plist を削除します。failed upgrade の retry は行いません。

upgrade 前には wrapper と `v2-single-mac-upgrade.sh` の両方が current GUI launchd domain から known current/legacy CUMG maintenance label を検査します。wrapper 自身の exact current label 以外に loaded job があれば `stale_maintenance_jobs` で拒否し、active job は自動停止しません。privacy-bounded な state/runs/last-exit の確認には `scripts/v2_launchd_maintenance_job.py inspect` を使います。stale job が running でないことを確認した後だけ `cleanup-stale` で bootout し、matching private temporary plist のみ削除できます。matching maintenance job が active の間は cleanup 自体を拒否します。

導入済み Hub/Agent のラベルは変更しません。旧サービスのラベルは、リポジトリ設定やシェルのユーザー名ではなく、対象 GUI UID に OS が登録しているローカル短縮名から導出します。改名後も旧 LaunchAgents が残る場合のみ、ローカルの実行環境に `CUMG_LEGACY_LAUNCHD_ACCOUNT` を設定できます。検証済みの旧 Gateway を個別に指定するには `CUMG_V1_GATEWAY_LABEL` を使います。上書き指定は対象ユーザーの役割別 plist と実行ファイルに一致し、読み込み済みなら launchd 上のプロファイルと実行ファイルにも一致する場合だけ有効です。未検証の旧サービス、サービスのラベル系統の競合、一覧取得失敗時は代替サービスを停止する前に拒否します。ローカルの値を共有設定や Issue に記載しないでください。サービスのラベル変更は自動では行いません。

signing は exact 40-hex `CUMG_V2_MACOS_CODESIGN_FINGERPRINT` を優先します。display-name の `CUMG_V2_MACOS_CODESIGN_IDENTITY` は、valid certificate が exactly one に解決できる場合だけ compatibility fallback として使えます。選択 certificate の exact Team ID を **sign 前に** 検証し、sign 後も stable identifier / Team-ID designated requirement を再検証します。ad-hoc fallback はありません。

成功する upgrade の順序は次です。

1. CUMG/Handoff source provenance、quarantine=0、loaded service、既知 Hub/Agent launchd family の競合なし、exact current one-shot wrapper 以外の stale CUMG maintenance job がないこと、Agent-owned Handoff idle を locator/owner data を出さずに確認;
2. 1つの merged CUMG commit から paired binaries を build し、exact reviewed Handoff `dist` / `package.json` / lockfile と CUMG runtime host script から private `runtime-<cumg>-<handoff>` generation を stage。lockfile-pinned production dependency だけを lifecycle script 無効で導入し、runtime generation を symlink-free に保つため npm command shim の `.bin` link を除去、残存 dependency symlink を拒否した上で、service を止める前に configured Node executable で staged entrypoint の import 成功を確認;
3. Handoff host helper を新 generation へ copy して stable sign。live helper は in-place 変更しない;
4. old binaries/config、Handoff env、helper copy、runtime dependency を含む self-contained old Handoff generation を private rollback bundle に保存。dependency が欠けた archive は external-runtime reference のまま扱い、その runtime の cleanup を許可しない。authoritative Hub/Agent state は drain 後だけ保存;
5. Hub を先に signal して admission close/drain、Hub/Agent/signer unload 後、alternate の既知 Hub/Agent label を plist を削除せず bootout + disable し、stopped quarantine を再確認;
6. stopped 状態で private Handoff env と Agent plist を staged generation へ atomic retarget し、paired CUMG binaries を atomic replace;
7. merged CUMG source commit、exact Hub/Agent・control・capability schema version、package version、binary SHA-256 を持つ schema 4 `runtime-manifest.json` を作成;
8. signer -> Hub -> Agent で起動し、既知 launchd family の競合がないことを再確認してから read-only Handoff status を含む `v2_doctor` を実行;
9. doctor healthy の後だけ、eligible な未参照 `runtime-*` code directory を prune。active runtime、legacy external rollback reference、bounded recent generations、symlink/unsafe candidate は保護または拒否。checkpoint/key/env/audit/control/rollback data は cleanup candidate 外。

例:

```bash
export CUMG_V2_EXPECTED_CUA_VERSION=0.19.3
export CUMG_V2_MACOS_CODESIGN_FINGERPRINT=0123456789ABCDEF0123456789ABCDEF01234567
export CUMG_V2_MACOS_TEAM_ID=ABCDEFGHIJ
export CUMG_V2_HANDOFF_SOURCE_ROOT="$HOME/x-code/mcp-execution-handoff"
export CUMG_V2_EXPECTED_HANDOFF_COMMIT=<reviewed-40-hex-commit>

scripts/v2-single-mac-upgrade.sh --preflight-only
python3 scripts/v2_launchd_maintenance_job.py run-upgrade
```

preflight は service stop/restart を行わないため direct 実行で構いません。actual cutover は ad-hoc launchd job ではなく reviewed one-shot wrapper を必ず使います。upgrade が non-zero でも temporary job の bootout/plist cleanup 後にその exit を返し、retry はしません。最初の pinned cutover 後は `CUMG_V2_HANDOFF_SOURCE_ROOT` を explicit reviewed checkout として渡してください。runtime の `CUMG_V2_HANDOFF_ROOT` は immutable staged code を指し、development checkout ではありません。

rollback bundle は old-binary / old-state / Handoff-code の明示的 evidence set です。new runtime が進めた state に old binary だけを戻してはいけません。post-start failure は new profile を fail closed で停止し、recovery は explicit operator action に限定します。

expired-recovery abandonment は signed checkpoint を削除する前に private append-only JSONL audit を書きます。record は timestamp、recovery epoch、prior closed recovery status、bounded result code のみです。locator、process/window/context/intervention ID、principal、action digest、TURN credential、Human input、payload は保存しません。audit append が失敗した場合は abandonment を拒否し、recovery を authoritative のまま維持します。

## Unified operator status

この profile の通常の最初の診断には `v2_status` を使います。reviewed LaunchAgent が導入済みなら、Hub/Agent plist から Handoff control socket、Cua command/version、mutation-authority path という必要な exact non-secret field だけを read-only で取得し、それ以外は `v2_doctor` と同じ bounded single-Mac default を使います。

```bash
"$HOME/Library/Application Support/computer-use-mcp-gateway/bin/v2_status"
"$HOME/Library/Application Support/computer-use-mcp-gateway/bin/v2_status" --json
```

JSON schema v1 が stable machine-readable contract です。overall operator status、Agent/control-plane connectivity、backend status、#226 の5つの readiness lane、quarantine/replay-safety と #233 incident-review availability、privacy-bounded Handoff lifecycle、mutation-authority owner/epoch、verified runtime identity、read-only online-recovery key readiness、#234 maintenance status/phase、stable な `primary_reason` と supported `next_action` を返します。takeover locator、intervention/recovery ID/epoch、device/principal identity、command/argv/cwd/env、typed text、URL、screenshot、clipboard、credential、grant、fingerprint、private recovery-key material は出力しません。

reviewed single-Mac profile で northbound MCP を有効にすると、`cumg_status` が同じ schema-v1 composition を agent-facing の推奨 first diagnostic として公開します。packaged Hub は shared status collector に必要な install/run root だけを設定し、`v2_status` と `cumg_status` は同じ `v2_doctor` observation、Handoff status、maintenance record、runtime pairing、recovery readiness、`build_operator_status` decision path を使います。`cumg_status` はそのdeviceに少なくとも1つ exact capability grantを既に持つprincipalにだけ表示しますが、live Agent capability advertisementは要求せず、Agent offline時も利用できます。call自体はHub-local/read-onlyで、effectful operation IDを割り当てずAgentへdispatchしないため、status照会だけでpersistent quarantineを作りません。

`v2_status` は composition-only です。ある lane の `ready` は別 lane の authorization ではなく、quarantine resolve、mutation authority switch、Handoff resume/cancel、upgrade retry/resume、operation replay はできません。`review_incident` は #233 incident-brief、`complete_recovery` は既存の explicit Handoff/recovery flow、`inspect_upgrade` は `v2_maint upgrade-status`、configuration/backend code は `v2_doctor` または backend diagnostics へ進むための案内です。evidence が unknown/mismatch の場合は `unknown` / `unavailable` / `action_required` に fail closed し、healthy と推測しません。

runtime section は incident 前に3つの read-only compatibility signal も返します: `runtime_pairing=compatible|skewed|unknown`、`operator_tooling=compatible|stale|unavailable|unknown`、`checkpoint_reader_compatibility=compatible|incompatible|unknown` です。runtime pairing は owner-private な schema-4 manifest、installed Hub/Agent/operator binary の exact SHA-256 identity、さらに直接起動された `v2_status` / `v2_doctor` では実際に実行中の executable digest から導出します。checkpoint reader check は authoritative Hub checkpoint の bounded schema metadata だけを読み、state を変更しません。skew/stale、checkpoint より明示的に古い reader、または pairing evidence 不明の場合、`v2_status` は `next_action=inspect_upgrade` を返します。authority-bearing recovery の前に durable upgrade status を確認し、review済み version-paired runtime を復元してください。source checkout の新しい `v2_maint` だけを古い install へコピーする ad-hoc repair は support しません。

macOS online-recovery provider では `recovery.key_readiness` も `ready` / `unprovisioned` / `sealed_key_missing` / `hub_verifier_missing` / `public_key_mismatch` / `helper_unavailable` / `readiness_unknown`（他platformでは `unsupported`）を返します。このcheckはstrictly read-onlyで、keyのcreate/rotateやsign/user-presence operationは実行しません。local sealed representationが存在する場合だけ、runtime manifestでexact identityをverify済みのinstalled `v2_recovery_enclave_helper public` を実行し、その公開鍵をHub verifierとlocal比較します。`unprovisioned` は通常/offline operationを壊しませんが `recovery.key_next_action=provision_recovery` を表示します。partial provisioning/helper failureは同じremediation付きdegraded、public-key mismatchはaction-requiredです。修復はexplicit `v2_recover init-key` とreviewed public-verifier transferで行い、diagnosticはtrustを自動修復しません。

## `v2_doctor`

`v2_doctor` は read-only です。quarantine resolve、work dispatch、secret content read、raw command/result/desktop data 出力は行いません。

report には operator automation 向けの additive な `readiness` summary を含めます。readiness は第二の authorization model ではなく、既存の authenticated Agent/Hub state、advertised capability、backend diagnostics、mutation authority、durable quarantine state から lane ごとに導出します。lane は `control_plane`、`computer_use_observation`、`filesystem_observation`、`effectful_execution`、`browser_effectful_execution` です。observation lane が `ready` でも effectful authority を意味しません。既存の top-level `overall` は conservative aggregate doctor result のままなので、bounded observation lane が `ready` でも `overall=unsafe` になり得ます。lane availability が必要な caller は `overall` を独自解釈せず `readiness` を確認します。

durable blocking operation が存在する場合、supported effectful lane は `indeterminate_fenced`、`blocking_operation_retry_safe=false`、`operator_action=inspect_reconciliation_status` を返し、独立に確認できた observation lane は `ready` のまま利用できます。transport/backend/state evidence が欠落・不整合なら、該当 lane は healthy と推測せず `unavailable` または `unknown` に fail closed します。`unsupported` は authenticated device がその lane を advertise していないことを意味します。この summary は `confirmed_completed` / `confirmed_not_executed` を推論せず、quarantine clear、retry、replay、dispatch も行いません。

`v2_doctor` 自身を live single-Mac Agent の `execute_process` / `shell` 経由で起動すると、live Hub では quarantine されていない実行中operationでも、restart-safe Hub checkpoint上では `HubRestartAfterDispatch` として見えます。doctor がこれを `diagnostic_self_observation=restart_safe_active_caller` と分類できるのは、doctor process が現在launchdでrunningなAgent processの子孫であること、Agent -> Hub loopback transportがestablishedであること、checkpointがenrolled device 1台かつquarantine-shaped entry 1件だけであること、そのentryがregistryのcurrent generationに属するprocess/shell operationであること、durable dispatch bindingが存在して`auto_reconciling`であることをすべて満たす場合だけです。caller-supplied operation IDは判定に使いません。条件欠落/不一致、複数entry、older generation、実際のindeterminate reasonは従来どおりblocking `live_quarantine` errorのままです。この分類はdiagnostic表示だけを変え、restart restore時の Dispatched -> durable `Indeterminate` 変換、quarantine、no-replay、state mutationのsemanticsは一切変更しません。

standard profile では次を確認します。

- runtime manifest schema 4、exact Hub/Agent・control・capability schema version、source commit、`v2_hub` / `v2_agent` / `v2_maint` / `v2_doctor` / `v2_status` / `v2_recover` / `v2_recovery_enclave_helper` / `v2_grant_signer` の exact SHA-256 identity;
- authoritative Hub checkpoint の readability と current registry/capability schema;
- macOS online-recovery readiness: local sealed-key presence、exact manifest-verified helper availability、user-presence promptなしでのHub verifierとのpublic-key一致;
- enrolled single-Mac device が 1 台だけであることと current generation;
- Agent checkpoint readability と exact Hub/Agent generation pairing;
- live quarantine count;
- Hub/Agent/external-signer LaunchAgent の running state、privacy-bounded な current/legacy CUMG maintenance-job presence、Agent -> loopback Hub transport の established 状態;
- private signer socket と parent permission;
- server certificate と pinned Agent trust root の validity;
- 実 Cua Driver version と explicit reviewed pin の一致;
- private control socket 経由の Agent-owned Handoff status。output は bounded guidance（idle / exact recover-reissue / exact recover-rebind-or-prior-surface-absent時のabandon / active / faulted）のみで、locator や owner/intervention ID は出力しない。

JSON output は local operator automation に利用できます。

```bash
"$HOME/Library/Application Support/computer-use-mcp-gateway/bin/v2_doctor" \
  --expected-cua-version 0.19.3 \
  --json
```

exit status は healthy=`0`、degraded/warning=`1`、unsafe/error=`2` です。non-zero result を indeterminate operation の replay / quarantine clear 許可として扱ってはいけません。

## Acceptance

single-Mac upgrade を healthy とする前に最低限次を満たします。

- `v2_doctor` が `overall=healthy`;
- restart 後に fresh authenticated Agent generation がある;
- live quarantine が 0 のまま;
- schema-4 runtime manifest が installed paired binary と exact Hub/Agent・control・capability schema を verify;
- Handoff が recovery/resume/fault なしの idle;
- harmless northbound semantic smoke が durable terminal `Completed` に到達;
- operator-selected bake period が終わるまで old binary/state rollback pair を保持。

さらに dirty/diverged source や live quarantine など、少なくとも 1 つの unsafe upgrade を拒否させ、binary replacement が起きないことを確認します。
