# リリースの流れ

paludarium の新しい版は、決まった流れで自動的に公開されます。人が判断するのは、
release PR をマージするかどうかだけです。詳しい手順と、すべての確かめの一覧は、
英語の [Release process](/release) にあります。

## 流れ

1. **release PR**：[Release Please](https://github.com/googleapis/release-please) が、
   main に入ったコミットの種類（Conventional Commits）から次の版を決めて、版を更新する
   release PR を開いたままにします。リリースノートは release PR の本文に書かれ、
   `CHANGELOG.md` は作りません。
2. **マージ**：人が release PR をマージします。毎週月曜には、自動でマージする仕組みもあります。
3. **同じコードでの確かめ**：マージしたコードで、[テストと検証](./design/quality) のすべて
   （3 つの OS、4 つの WebAssembly の環境、JIT ありとなし、速さの測定）を動かし、
   受け入れの条件がそろったことを確かめます。
4. **公開**：12 の crate を crates.io に、`@aletheia-works/paludarium-wasm` を npm に、
   Trusted Publishing（OIDC）で公開します。続けて、npm と同じファイルを JSR に、
   パッケージにリンクした GitHub リポジトリの OIDC で公開します（0.15.0 の次のリリースから）。
   npm と JSR には provenance を付けます。人の承認は待ちません。
   JSR への公開には Deno 2.8.1 を使い、dry run とアップロードの前にその版であることを確かめます
   （CI は setup-deno で、`mise.toml` は mise で固定します）。Deno 2.8.2 以降は、公開するときに
   Wasm の import のモジュール名を書き換えるためです（denoland/deno#34549）。`env` が `./env` に
   なり、JSR の 0.15.0 の `paludarium.wasm` は import オブジェクトで読み込めなくなったので、
   その版は削除しました（denoland/deno#37171）。JSR はそのときの成功した公開タスクを残すので、
   0.15.0 をもう一度アップロードしても断られます（`duplicateVersionPublish`。`deno publish` は
   アップロードせずに終了コード 0 で終わります）。そのため 0.15.0 は JSR なしでリリースしました。
   また、jsr.io の前の CDN は版のメタデータ
   （`<version>_meta.json`）を 1 年キャッシュし、削除した 0.15.0 も 200 を返し続けたので、
   JSR の版のメタデータは毎回新しい `?uncached=` のクエリを付けて問い合わせます。
   公開のコマンドの結果（receipt）と `publication-progress.json` は、run の artifact
   `publication-progress-attempt-<n>` に、ジョブが止まったときも残ります。各コマンドの出力は
   `stdout.redacted.log` と `stderr.redacted.log` として残ります。そこでは、環境の秘密
   （名前が token、secret、password、key、auth を表す変数の値）と、形の分かるトークン
   （OIDC の ID トークンのような JWT、npm・crates.io・GitHub のトークン）を `[redacted]`
   に置き換えます。失敗かタイムアウトしたコマンドは、両方の末尾を同じように伏せてジョブのログに出します。
   ただし、失敗するのが正しい検査（パッケージの検査の `packed-missing`。自分で stderr を読みます）は出しません。
   ログでは、その出力の前後で GitHub のワークフローコマンドを止めます。
   元の `stdout.bin` と `stderr.bin` はランナーに残し、artifact には入れません。
   置き換えは秘密をそのままの形でしか見つけないので、ツールが URL エンコードやエスケープをして
   出した秘密と、8 文字より短い秘密は伏せられません。artifact は 90 日残ります。
5. **タグ**：すべての公開が成功した後で、最後にタグと GitHub Release を作ります。
   GitHub Release の本文には、マージした release PR の本文のリリースノートを使います。
   ノートが本文に入りきらないとき、Release Please はそれを
   `release-please--branches--main--components--paludarium--release-notes` ブランチの
   `release-notes.md` に置き、本文にはそこへのリンクだけを書きます。そのときは、release PR を
   マージした時点のそのブランチのファイルからノートを読みます。
   Release Please はそのブランチをまず main に合わせ、それからファイルを書くので、書き込みが
   失敗すると（0.22.0 では GitHub が "The rule did not run because of a timeout" と答えました）
   ブランチにファイルが残りません。そのときは、マージより前でこの版のノートを持っていた
   いちばん新しいブランチの head（ブランチの activity から探します）のファイルを読みます。
   Release Please のほうは、オーナーがファイルを戻すまで、push のたびに
   "Failed to find file: release-notes.md" で止まります（戻す head はブランチの activity にあります）。
   ノートに載っていないコミットも書き足します。前の Publish の run が止まっている間に main が
   進んで、公開するのが release PR のマージコミットより後の main の head になったときの、
   マージより後のコミットと、Release Please が最後に PR を更新した後（PR 自身のコミットの親より後）、
   マージより前に main に入ったコミット（その run が失敗していた間など）です。そのうち
   `feat`、`fix`、`perf`、`revert` を、Release Please と同じ形でそれぞれの節に書き足します。
   互換を壊す変更（`!` か `BREAKING CHANGE:` の footer）は、その説明を
   `⚠ BREAKING CHANGES` の節にも書きます。
   次の release PR はタグより後のコミットしか数えないため、ここで書き足さないと、
   どのリリースノートにも載りません。

runner が取らなかった job（GitHub の「was not acquired by Runner」の注記つきで、ステップを
1 つも動かさずに取り消されたもの）だけで落ちた run は、その失敗した job が 2 回まで自動で
再実行され、証拠はいちばん新しい attempt で判断します。`ci.yml` の push の run と、人が起動した
`quality.yml` か `macos-quality.yml` の run は `rerun-unacquired.yml` が、ほかの run は証拠
（`scripts/release/evidence.py`）が自分で再実行します。GitHub は、証拠のトークンが起動した
run には `workflow_run` を起こさないためです。

リリースのスクリプトは、GitHub API と crates.io・npm・JSR の読み取り（GET）に答えが
返らなかった（接続が切れた、タイムアウトした、TLS・ネットワーク・DNS で失敗した、答えの形が
壊れていた）か、5xx が返ったときに限り、5 秒、20 秒、60 秒待ってやり直します
（`scripts/release/policy.py` の `READ_RETRY_DELAYS`）。レジストリの 404 は「その版はまだない」
という答えなので、やり直しません。証明書の検証に失敗したときも、やり直しても変わらないので、
その場で「unreachable」として止めます。書き込み（POST や `cargo`・`npm`・`deno` の publish）は、
答えが届かなくても反映されたかどうか分からないので、やり直しません。
GitHub が断った、または答えなかった dispatch や再実行は、そのエラー（状態コードつきの
`GitHub request refused`、または route つきの `GitHub unreachable: POST`）で証拠を止めます。
手で続ける前に、それが反映されたかどうかを GitHub で確かめてください。

確かめの job がエミュレーターと関係のない理由（ブラウザーがページを読み込めなかった、
runner がなかったなど）で失敗したら、同じ run の中でその job を再実行します。そのあと、
release-acceptance がもう動いていればその失敗した job を、最後に Publish の run の失敗した
job を再実行します。再実行した job の artifact は、いちばん新しい attempt のものを使います。
ただし、速さを測る `wasm-programs / differential (ubuntu-latest, node)` の job は
再実行できません。同じバイナリーで測り直すことになるためです。

公開に失敗したら、同じ run の中で止まった job を再実行します。公開済みの版は digest を
確かめるだけで飛ばし、残りだけを公開します。公開されていない版にタグが付くことはありません。
原因が公開のスクリプト自体にあるときは、再実行しても同じスクリプトが動いてまた止まります。
その場合は修正を main にマージします。その後の head の Publish の run は、その head の確かめを
改めて行い、同じように公開済みの版を確かめてから残りだけを公開します。そのため、その head の
crate は公開済みの digest と同じでなければなりません（違えば、何もアップロードせずに
止まるので、それまではパッケージの中身を変える変更をマージしません）。npm の tarball は
同じになりません。package check は `target/release-evidence/package-<time_ns>/` でビルドし、
`paludarium.wasm` にはその下の依存のパスが残るためです。そこで、integrity の違う公開済みの
npm の版は、レジストリから取った tarball（レジストリの integrity と一致するもの）が、
`paludarium.wasm` の中のそのディレクトリ名を除いて同じファイルと同じバイトのときに限り認め、
JSR にはその公開済みのファイルを出します。JSR と npm は同じバイトになります。それ以外の違いが
あれば、何もアップロードせずに止まります。リリースノートには、
ほかの後の head と同じく release PR より後のコミットを書き足すので、どのリリースにも載らない
コミットは出ません。0.15.0 は、この形で JSR への最初の問い合わせで止まりました。

版を公開している間は main を静かにします。release PR をマージしてから、その `Publish` の
run の `tag` job が成功するまで、ほかの PR をマージせず、auto-merge（dependabot のものも）も
止めておきます。マージすると、公開中の head の `ci.yml` の push の run が取り消されて証拠が止まり、
次の head は最初からやり直しになります（0.19.0 と 0.22.0 はこれで止まりました）。これはコードではなく、
マージする人が守ります。

Release Please が `release-notes.md` を書けなかったとき（以後の Release の run はすべて
"Failed to find file: release-notes.md" で止まります）は、オーナーが手でファイルを戻します。
このブランチを force-push するワークフローはありません。ブランチの activity
（`gh api 'repos/aletheia-works/paludarium/activity?ref=refs/heads/release-please--branches--main--components--paludarium--release-notes&per_page=10'`）から、失敗より前のいちばん新しい `push` の `after`、つまりファイルを持っていた
最後の head を探し、その head に `release-notes.md` があることを確かめてから、ブランチをそこへ戻します：
`gh api -X PATCH repos/aletheia-works/paludarium/git/refs/heads/release-please--branches--main--components--paludarium--release-notes -f sha=<head> -F force=true`。
`tag` job はどちらの場合でも自分でそのノートを見つけます。

## 公開する crate

依存の順に、`paludarium-types`、`paludarium-host`、`paludarium-mmu`、`paludarium-vfs`、
`paludarium-loader`、`paludarium-decoder`、`paludarium-cpu`、`paludarium-jit`、
`paludarium-jit-native`、`paludarium-kernel`、`paludarium-runtime`、`paludarium` の 12 個です。0.x の間は、
minor を上げることで互換を壊す変更をすることがあり、その場合はリリースノートに書きます。

確かめるツールチェーンは、`rust-toolchain.toml` に固定した nightly です。どの crate も `rust-version` は
最新の stable の Rust で（`scripts/bump-pins.py` がリリースごとに上げます）、パッケージの検査は crate の外の
利用者をその stable の Rust でもビルドします。WebAssembly 版（Rust の Wasm アダプタと、wasm32 の
`paludarium-host`）は、nightly の build-std と atomics の wait を使います。
パッケージの検査は、本番の Wasm を診断用の機能なしで、DWARF のデバッグ情報も入れずに（`mise run wasm:build` と同じ
`-C debuginfo=0`）ビルドし、JSR へのアップロード全体が JSR の上限の 20 MiB（jsr-io/jsr の `api/src/tarball.rs` の
`MAX_TOTAL_FILE_SIZE`）未満であることを確かめます。
