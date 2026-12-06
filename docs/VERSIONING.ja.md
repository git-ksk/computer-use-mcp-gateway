# Versioning と release policy

> この日本語版は [`VERSIONING.md`](VERSIONING.md) の翻訳です。**英語版を canonical（正典）とし、解釈に差がある場合は英語版を優先します。**

CUMG は Semantic Versioning を採用し、pre-1.0 policy を明示します。

release line は **0.9.x** です。`v0.9.0` が Privacy-safe Auditability & Recovery Resilience baseline で、source-only pre-release として公開します。

## Version format

version は `MAJOR.MINOR.PATCH`、Git tag は `vMAJOR.MINOR.PATCH` を使います。

例: `0.2.1`、`0.3.0`、`0.10.0`、`1.0.0`。

`0.9.x` の次を必ず `1.0.0` にするルールはありません。project が 1.x compatibility commitment を引き受ける準備ができるまでは、`0.10.0`、`0.11.0` 以降の pre-1.0 minor を使えます。

## PATCH: `0.y.Z`

current minor line の shipped public contract と互換性を維持する場合は patch release を使います。

典型例:

- bug fix;
- compatible security hardening;
- reliability、observability、resource fix;
- compatible dependency/backend pin update;
- documented contract を維持する packaged-default correction。

Docs-only change は通常 crate version bump / tag を必要としません。docs-only patch release は、重大な published security/deployment instruction の訂正など、immutable な corrected release snapshot を残す operational value が高い場合に限ります。

## MINOR: `0.Y.0`

meaningful public-contract expansion、または deliberate incompatible pre-1.0 change がある場合は新しい minor release を使います。

典型例:

- 新しい northbound capability / capability family;
- advertised compatibility contract を持つ新しい supported backend;
- 新しい compatibility boundary を導入する protocol/schema behavior;
- deliberate incompatible command/configuration/behavior change;
- operator が依存できる内容を実質的に変える substantial runtime feature。

roadmap phase、PR count、elapsed time、documentation milestone だけでは minor version を上げません。

以前のrelease artifactにimplementationが含まれていても、advertised support contractから意図的にwithholdしていたprovider/platform capabilityは、後からacceptanceが完了しても過去releaseへ遡及してsupportedにはしません。その新しいsupport boundaryのadvertiseはpublic-contract expansionなので、次の適切なMINOR release（またはそれ以降）でshipし、older releaseのclaimは変更しません。

## 1.0 より前の breaking change

pre-1.0 breaking change は patch ではなく minor release で行います。`CHANGELOG.md` に明記し、user が configuration / integration behavior を変更する必要がある場合は migration guidance を提供し、relevant compatibility/schema/security docs を更新します。

compatibility を維持すること自体が vulnerability を残す security emergency では breaking change を許可します。release note には break と security reason を記載しますが、適切な時期より前に exploit-sensitive detail を公開しません。

## Schema version は独立管理

project/crate version、wire protocol schema、capability-advertisement schema、durable-state schema はそれぞれ目的が異なります。released v0.7 baseline は live pairing を CONTROL_SCHEMA_VERSION = 12、capability schema 8、DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION = 8、HUB_AGENT_SCHEMA_VERSION = 6 のまま維持し、released v0.6 と live protocol boundary は同じです。一方で v0.7 は durable execution-safety state を schema v14、Agent M1 persistence を schema v6 へ進めます。released v0.5 は control 10 / capability 6 / registry 8 / Hub-Agent 6、historical #106 v0.6 development pairing は control 11 / capability 7 でした。outer signed envelope は変わらないため HUB_AGENT_SCHEMA_VERSION は6のままです。mixed live version は fail closed です。 released v0.8では #377 のHub-authoritative pre-enqueue non-delivery evidenceのためHub durable execution-safety stateだけをschema v15へ進めます。historical v0.7 schema-v14 stateはreadableのまま、live control/capability/registry/Hub-Agent pairingも12/8/8/6のままです。
v0.11.0 candidateの#283では、provider-neutral durable revision / writer-epoch fencingのため **Hub M1 persistence schema 7** も追加します。これはexecution-safety schema とは別のboundaryで、live 12/8/8/6 protocol pairingは変更しません。historical Hub M1 schema 5/6はunfenced migration inputとして受理しますが、最初のauthoritative Hub writerはservice開始前にpositive revision/epoch fence付きschema 7をpublishします。schema 7でfence欠落はfail closedです。offline maintenanceはlegacy 5/6 writer shapeを維持し、schema 7へのauthority-bearing maintenanceはexisting epochのままconditional publicationでrevisionを進めます。その後restartしたHubはstrictly newer epochを取得します。

- `CONTROL_SCHEMA_VERSION` は live control-schema compatibility boundary が変わるときに変更;
- capability-advertisement schema version は live advertisement boundary が変わるときに変更;
- `DEVICE_REGISTRY_SNAPSHOT_SCHEMA_VERSION` と `GRANT_LEDGER_SNAPSHOT_SCHEMA_VERSION` は persisted structure を独立に versioning し、future `CONTROL_SCHEMA_VERSION` bump だけを理由に変更しない。persisted structure 自体が変わる場合だけ bump する;
- historical v0.2.x checkpoint は当時の control schema number を persisted registry / grant-ledger tag に流用していました。runtime restore が support する reviewed lineage は registry 2/capability 2、3/capability 3、4..=6/capability 4、7/capability 5、released v0.5 の 8/capability 6、historical #106 v0.6 の 8/capability 7、current v0.6 の 8/capability 8 です。grant-ledger tag は独立に versioning します。prototype tag 1、unknown/future tag、不可能な control/capability pairing は fail closed;
- migration 時に historical capability advertisement を live authority へ昇格させない。Hub は historical pairing を検証し、device identity / generation を restore した上で device を offline にし、dispatch 前に current live schema の fresh Agent advertisement を要求する;
- crate release だけを理由に schema version を自動 increment しない;
- schema change から算術的に crate version を決めず、public compatibility impact に応じて PATCH/MINOR rule を使う。

既に supported な release line の checkpoint を、wire/configuration behavior を変えず backward-compatible に restore する persisted-state migration は PATCH で扱えます。documented persisted-state version の support removal、新しい incompatible persisted-state shape、operator に state transformation を要求する変更は新しい compatibility boundary なので、pre-1.0 では通常 MINOR が必要です。したがって、この backward-compatible checkpoint migration 自体は **MINOR version bump を要求しません**。

## Durable-state writer compatibility と maintenance pairing

execution-safety durable-state schema は crate version とは独立した operational compatibility boundary です。operator がたまたま新しい maintenance binary を実行したという理由だけで、offline recovery が古い authoritative checkpoint を新しい representation に暗黙変換してはいけません。

そのため `v2_maint resolve` は input checkpoint が support する writer contract を維持し、post-resolution state をその contract で表現できるか検証し、表現できない場合は **publication 前に** fail します。packaged deployment では `v2_hub` と `v2_maint` を同じ reviewed build/release artifact から install し、pair として一緒に upgrade します。rollback checkpoint を保持する場合は対応する version-paired binary も rollback asset として保持してください。新しい source checkout の maintenance binary を、古い deployed Hub と pair された binary の代替として任意に使う運用は support しません。

`inspect-quarantine` のような read-only inspection command は recovery authority にはならず、supported checkpoint を mutate せず読むことができます。authority-bearing maintenance で intended Hub が必要な durable representation を読めない場合は、先に documented compatible Hub + maintenance path で upgrade してください。state の手編集、forced schema downgrade、release tag の移動で回避しません。

## `1.0.0` の条件

`1.0.0` は **CUMG が stable public compatibility contract を維持する意思を持つ**ことを意味します。あらゆる機能が実装済みであることを意味しません。

`1.0.0` より前に、少なくとも次を満たします。

1. supported northbound semantic surface と core execution-safety invariant を明示的に stable と位置付ける;
2. supported upgrade に必要な control/capability schema compatibility と failure behavior を文書化する;
3. supported backend/deployment compatibility matrix を文書化し、repeatable acceptance evidence で裏付ける;
4. versioning、release、security、support、deprecation rule を文書化し、実際の運営で守る;
5. maintainer が 1.x 内では backward-compatible change を維持し、emergency security case を除く deliberate public-contract break を future major release に限定する準備ができている。

feature count は 1.0 gate ではありません。product boundary を先に変更しない限り、fleet management、remote desktop、generic device fabric、broad orchestration、すべての backend capability は 1.0 の必須条件ではありません。

## Deprecation と support

1.0 より前は practical なら deprecation を推奨しますが、incompatible change は migration note 付きで次の minor release に入れられます。

1.0 以降:

- compatible addition/deprecation は minor release;
- fix は patch release;
- intentional public-contract removal/break は新しい major release;
- 通常、deprecated public surface は removal 前に少なくとも1つ後続 minor release の間は利用可能にします。security 上必要なら早期 removal を許可します。

1.0 より前は **latest released minor line** のみを actively supported line とします。古い 0.x line は best-effort で routine backport は行いません。severe security backport は discretionary exception であり、LTS promise ではありません。

## Release-candidate artifact

`v0.8.0` GitHub Release は **source-only** です。verified CI archive は release evidence のままで official binary Release asset にはせず、supported distribution へ暗黙昇格させません。

`Release Candidate Artifacts` workflow は引き続き Linux / macOS / Windows の bounded native candidate を build します。manifest schema v3 は package version、exact CUMG source commit、exact Hub/Agent・control・capability schema version、platform/architecture、exact allowlisted file、size、SHA-256 identity を記録します。Linux / Windows candidate は distribution evidence のままです。

reviewed packaged V2 CLI は、Cargo package version と reviewed build path が埋め込んだ source commit を含む bounded human-readable `--version` identity も公開します。release-candidate smoke は fresh extraction 後の archive 内 binary に `--version` を実行し、両方が closed artifact manifest と一致することを要求します。この出力は operator convenience に限定し、install / pairing / upgrade / rollback の authoritative identity は引き続き manifest/hash verification です。明示的な reviewed source commit を与えない ad-hoc build は runtime で Git を読んだり identity を捏造したりせず `commit unknown` と表示します。

macOS single-Mac candidate はさらに #237 install-capable profile を実装します。exact reviewed `mcp-execution-handoff` commit を bind し、`v2_recover` / Secure Enclave helper、bounded install/upgrade support file、LaunchAgent template、separately manifested self-contained Handoff runtime payload を含みます。checksum drift、unexpected/missing file、unsafe path、symlink、inner/outer commit mismatch、production dependency 不足は fresh verification で fail closed です。artifact manifest は distribution evidence に限定し、installed schema-4 `runtime-manifest.json` は exact Hub/Agent・control・capability schema version と source/package/binary identity を bind し、`v2_doctor` が検証します。

supported clean single-Mac install では CUMG/Handoff source checkout は不要です。ただし deployment trust/secrets、stable device/resource/proxy identity、Cua、Node.js、operator-selected Apple code-signing identity は別途 provision します。activation 前に installer は verified artifact bytes を private staging へ copy し、TCC-sensitive local executable/helper に既存の stable Team-ID signing boundary を適用します。CI candidate を Apple-notarized public installer とは claim しません。

同じ verified macOS artifact が normal upgrade input です。bundled one-shot maintenance wrapper は no-auto-retry durable upgrade transaction、fail-closed quarantine/Handoff/mutation-authority check、paired rollback asset、restart ordering、post-upgrade `v2_doctor` verification の既存契約を維持します。historical source-build path は maintainer-only です。

normative install/upgrade/distribution contract は [`v2/V2_RELEASE_ARTIFACTS.ja.md`](v2/V2_RELEASE_ARTIFACTS.ja.md) を参照してください。**official** binary GitHub Release では reviewed SBOM/license inventory と、published archive checksum を protected source/workflow identity に bind する provenance/attestation も添付します。publication metadata / signature / SBOM / attestation は execution/recovery authority にはなりません。

## Release procedure

通常 release は `main` から dedicated release PR で準備します。

1. 対象 implementation/docs change が `main` に merge 済みであることを確認。
2. current `main` から `release/vMAJOR.MINOR.PATCH` を作成。
3. `Cargo.toml` と対応する `Cargo.lock` package version を更新。
4. `CHANGELOG.md` に release section を追加し、compatibility/breaking note と meaningful acceptance evidence を記載。
5. 新しい released state を表す必要がある status/version reference のみ更新。
6. admitted release scope について恒久 checklist [`PRODUCT_READINESS.ja.md`](PRODUCT_READINESS.ja.md) を完了し、各項目に evidence または scope に基づく明示的 N/A rationale を記録。
7. required CI と change class が要求する release-specific acceptance を実行。
8. protected `main` process で release PR を merge。
9. merge 後の `main` commit に annotated `vMAJOR.MINOR.PATCH` tag を作成。
10. matching GitHub Release を作成。0.x は pre-release、`1.0.0` 以降は alpha/beta/RC を明示する場合を除き stable とする。

published tag は immutable です。release tag を移動・再利用しません。問題があれば新しい patch/minor release で fix forward します。

## Pre-release identifier

final release 前に candidate build の validation が必要な場合だけ SemVer pre-release identifier を使います。例: `0.3.0-rc.1`、`1.0.0-beta.1`、`1.0.0-rc.1`。milestone count を増やすためだけには作りません。

## Changelog rule

`CHANGELOG.md` は release-oriented であり、commit log の複製ではありません。user/operator に重要な capability、compatibility、migration、security、supported-backend、reliability/operations、acceptance change を記載します。routine internal refactor と purely editorial change は、release claim に実質的な影響がない限り個別 bullet を必要としません。

v0.9.0 の #419 は durable execution-safety schema v16 を導入します。effectful MCP tool の optional `operation_purpose` は固定 v1 enum で、未指定は inspection で `unspecified` と表示します。過去の操作へ遡及記録せず、自由記述・秘密情報・実行証明・認可・replay authority として扱いません。v1–v15 の reader 互換を維持し、目的記録を持つ checkpoint の旧 schema への downgrade は拒否します。live Hub-Agent schema は変更しません。

v0.9.0 の #415 は型付き storage_capacity を追加し、live control/capability schema を 13/9 に更新します。registry/Hub-Agent schema は 8/6 のままです。旧 schema 8 の永続化済み capability advertisement は復元時に破棄し、接続時に新 schema を要求します。Hub/Agent/signer/operator tool を同じ版へ更新し、新 capability を必要な principal/device と signer policy に明示的に許可してください。自動権限付与は行いません。
