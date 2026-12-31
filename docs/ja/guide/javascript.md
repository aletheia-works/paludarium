# JavaScript とブラウザ

[`@aletheia-works/paludarium-wasm`](https://www.npmjs.com/package/@aletheia-works/paludarium-wasm)
は、x86-64 Linux のプログラムを、共有された WebAssembly のメモリの上で動かします。
ゲストのスレッド 1 つにつき Worker を 1 つ使い、スレッドが終わると次のスレッドに
使います。同じモジュールが、ブラウザでも
Node.js（`worker_threads`）でも動きます。[デモ](../demo) もこのパッケージを使っています。

```sh
npm install @aletheia-works/paludarium-wasm
```

0.15.0 の次のリリースから、同じファイルを JSR にも
[`@aletheia-works/paludarium-wasm`](https://jsr.io/@aletheia-works/paludarium-wasm)
として公開します。CI で確かめている環境は [対応環境](./platforms) のとおりで、
Deno は含みません。

## プログラムを動かす

```js
import { createPaludarium } from "@aletheia-works/paludarium-wasm";

const launcher = await createPaludarium({ wasmUrl: "/paludarium.wasm" });
try {
  const guest = launcher.run({
    program: "/guest",
    files: { "/guest": elfBytes }, // Uint8Array。既定の権限は 0755
    args: ["/guest"],
  });
  const output = new Response(guest.stdout).text();
  const errors = new Response(guest.stderr).text();
  await guest.stdin.getWriter().close();
  console.log(await guest.exited, await output, await errors);
} finally {
  await launcher.dispose();
}
```

- `createPaludarium({ wasmUrl })` は、パッケージに入っている `paludarium.wasm` を
  読み込み、まとめ役の Worker を起動します。`reserveHeap` は、launcher が起動時にメモリを
  上限の 1 GiB まで grow しておくかどうかです。省略すると、WebKit と、V8 が 15.7.100 より
  前の Node.js（Windows を除く）で grow します。そこでは、あとから grow すると動いている
  スレッドが失敗することがあるためです（設計の判断を参照）。ページには書き込みませんが、
  Linux では厳密なコミットの上限に数えられます。`false` にすると、そこでも必要になった
  ときに grow します。
- `run(options)` はゲストを 1 つ起動して、すぐに戻ります。`stdin` は
  `WritableStream` で、ゲストの `poll`・`select`・`epoll` は、端末と同じく、バイトが
  書かれるか閉じられたときだけ読めると見ます。そのため対話的なプログラムはキーを
  待てます。`stdout` と `stderr` は `Uint8Array` の `ReadableStream` で、
  `exited` は `{ kind: "exited", code }` か `{ kind: "signaled", signal }` になります。
- `exited` を待つ前に、2 つの出力を読み切り、`stdin` を閉じてください。
  まだ読んでいない出力は、JavaScript のメモリに上限なくたまります。読むのが遅くても、
  ゲストは書くのを止めません。
- `kill()` は、協調的な `SIGKILL` でゲストに止まるよう求めます。ゲストには自動の
  時間切れがないので、必要なら自分で期限を決め、止まらないときは launcher を
  `dispose()` してください。
- `diagnostics()` は、launcher の Worker と、共有メモリでの Worker 間の atomics の
  確認の結果を返します。ホストの設定を確かめるためのもので、形は決めておらず、
  変わることがあります。

### run の options

| 項目 | 意味 |
|---|---|
| `program` | 動かすプログラムの、ゲストの中での絶対パス |
| `args` | `argv`（`argv[0]` を含む） |
| `env` | 環境変数（オブジェクト） |
| `cwd` | 最初の作業ディレクトリ（既定は `/`。存在している必要があります） |
| `files` | 起動の前に作るファイル。パス → `Uint8Array` |
| `fileModes` | `files` の一部の権限（既定は `0755`） |
| `entries` | `files` の後に作る木。snapshot など（下を参照）。`filesystem` と一緒には使えません |
| `tty` | 端末の大きさ `{ columns, rows }`（0〜65535） |
| `filesystem` | 使い回す、`createFileSystem()` で作ったファイルシステム（下を参照） |
| `jit` | `true` にすると、よく通る x86-64 のコードを WebAssembly に変換する（既定は `false`） |
| `limits` | ゲストに上限を設ける `{ tasks, openFiles, memory }`（既定はゲスト自身の上限だけ。下を参照） |
| `network` | ゲストが届いてよい行き先と、ブラウザではそこに届かせる中継の `{ allow: [...], relay }`（既定はネットワークなし。下を参照） |

このパッケージは、ホストのディレクトリをゲストに見せません。ネットワークは、`network`
を指定したときだけ使えます。

`limits.tasks`（1〜4294967295）は、ゲストが同時に持てるタスクの数です。タスクは
スレッドと、回収されるまでのプロセスで、cgroup の `pids.max` と同じ数え方です。
それを超える `clone` や `fork` は `EAGAIN` で失敗します。ゲスト自身の
`/proc/sys/kernel/threads-max`（最初は 32768）も効き、2 つのうち小さいほうが上限です。`limits.openFiles`
（0〜1048576）は `RLIMIT_NOFILE` の天井で、Linux の `fs.nr_open` と同じです。
ゲストは両方の上限がこの値以下の状態で始まり、それより上には上げられません
（`EPERM`）。そのため、それ以上ファイルを開くと `EMFILE` になります。
`limits.memory`（0〜4294967295）は、ゲストが同時に使えるメモリのバイト数で、cgroup の
`memory.max` と同じです。ページは、初めて書き込んだときから、それを持つすべての
プロセスがマップを外すか終わるまで数えます。共有メモリと、`fork` が共有したページ
（書き込みで写すまで）は、1 回だけ数えます。上限を超える書き込みをしたプロセスは、
OOM killer と同じように `SIGKILL` で終わります。プログラム自身のセグメントのページは、
はじめて触れたときから数えます。フォールトがファイルから周りの 15 ページまでと一緒に
読み込むときです。収まらないページに触れたプロセスも同じように終わります。`execve` が
`ENOMEM` で失敗するのは、新しいプログラムのスタックが収まらないときと、上限より大きい
ファイルをディスクリプターから動かすとき（丸ごと読むため）です。そもそも収まらない
プログラムは `invalid-program` で失敗します。ゲストのソケットで待っているバイトも数え、
収まらない送信をしたプロセスも同じように終わります（`AF_MCTP` と `AF_NETLINK` では、送信が
`ENOMEM` で失敗します）。TCP の接続あてにホストに届いたデータは、収まらない間はホストで待ちます。
ただし接続ごとに 16 KiB までは受け取ります。届いたデータも数えるので、小さな上限で多くの接続を使う
プログラムは終わることがあります。ゲストのソケットの外で待つデータはまだ数えません
（[制限](./limitations)）。カーネル自身のファイル（`/dev` のノード、`/sys`、pidfd）の拡張属性も
数えます。Linux はこれをほかの方法では制限せず、収まらない属性を付けたプロセスはここでも
終わります。8 件を超える `poll` が待つ間に持つ一覧も数え、16 KiB を超えて持ち、
収まらない `poll` は `ENOMEM` で失敗します。ファイルの中身、そのほかのファイルの属性、パイプのバッファは数えません。

`network.allow` には、ゲストが TCP で届いてよい行き先と、引いてよい名前を並べます。
`"github.com:443"`、`"*.github.com"`（サブドメインすべて）、`"127.0.0.1"`（すべての
ポート）、`"[::1]:8080"` のように書きます。ランチャーのコーディネーターが、ゲストの
接続ごとに Node.js の `net.Socket` を開き、名前は Node の `dns.lookup` で引くので、
ゲスト自身のリゾルバがそのまま動きます（53 番ポートは、UDP でも TCP でも DNS の代わりに
届きます）。ほかの行き先はゲストには `ENETUNREACH`、
ほかの名前は `NXDOMAIN` です。ゲスト自身のソケットが待ち受けているループバックの
アドレスにはカーネルの中で届き、待ち受けていなければ拒まれます（`ECONNREFUSED`。
[ループバックのサーバー](./features#loopback-servers)）。ランチャーが
読めない項目は `invalid-program` です。

ブラウザは自分で接続も名前解決もできないので、ブラウザでは `network.relay` に、
ゲストの代わりにそれをする WebSocket の中継を `{ url, protocols }` で指定します。
パッケージにも 1 つ入っています（[ネットワークの中継](./relay)）。Node.js では
`relay` は省けます。ブラウザで `relay` がないと、`network` は `unimplemented` です。

## 実行の間でファイルを残す

`run()` のたびに、ほかとは切り離された、メモリ上のファイルシステムが作られます。
ゲストの間で状態を残したいときは、ファイルシステムを作って `run()` に渡します。

```js
const filesystem = await launcher.createFileSystem({
  files: { "/app/program": elfBytes, "/app/input": inputBytes },
  fileModes: { "/app/input": 0o644 },
});
const guest = launcher.run({ program: "/app/program", cwd: "/app", filesystem });
// 上と同じように、exited を待つ前に出力を読み切り、stdin を閉じます。
await guest.exited;
const entries = await filesystem.snapshot();
await filesystem.remove("/app/node_modules", { recursive: true });
await filesystem.dispose();
```

動いているゲストは、そのファイルシステムを独占します。その間は、`snapshot()`、
`remove()`、`dispose()` と、同じファイルシステムを使う 2 つ目の `run()` は断られます。
snapshot は、すべてのパスについて、権限、inode、リンクの数、ナノ秒の更新時刻と、
通常ファイルの中身かシンボリックリンクの行き先のバイト列を返します。
シンボリックリンクはたどりません。スナップショットは 272 MiB までで、それを超えると `snapshot()` は失敗します。
エラーなく作れたファイルシステムでも、超えることがあります。スナップショットはハードリンクごとに中身を書き
（作るときはまとまりを 1 回だけ数えます）、項目ごとに約 44 バイトとパスを書くので、大きなファイルへの
多くのハードリンクや、上限の 1,048,576 個に近い項目があると超えます。

### snapshot からファイルシステムを作り直す

`createFileSystem({ entries })` は、`snapshot()` が返すのと同じ形の一覧からファイル
システムを作ります。snapshot はそのまま渡せます。実行のたびに launcher を作り直す
ホストは、こうしてファイルシステムを引き継げます。

```js
const entries = await filesystem.snapshot();
await filesystem.dispose();
const next = await launcher.createFileSystem({ entries });
```

各項目は `path` と、種類のビットで通常ファイル・ディレクトリ・シンボリックリンクの
どれかを表す `mode` を持ち、`content`（ファイルの中身かリンクの行き先）、`mtimeNs`
（既定は 0）、`inode` を持てます。同じ `inode` の値を持つ項目は、1 つのファイルか
シンボリックリンクへのハードリンクになります。値そのものは引き継がず、`links` は
数え直すので、snapshot から項目を除いてから渡してもかまいません。新しいファイル
システムには必ず `/` と `/tmp` があります。それらや、`files` のために作られた
ディレクトリの項目は、そのディレクトリの権限と時刻を設定します。

作り直したものは、snapshot のパス、種類、権限、ファイルの中身、リンクの行き先、
更新時刻、リンクの数と、どのパスが同じ inode かを保ちます。UTF-8 でない名前は
snapshot の時点で置き換わっていて、アクセス時刻と変更時刻は引き継ぎません。

一覧は何かを作る前に確かめ、問題があれば kind が `"invalid-program"` の
`PaludariumError` が、最初の問題とそのパスを示します。

- `path` は絶対パスで正規化されていること（`.`、`..`、空、末尾の `/` を含まない）。
  4096 バイト未満で、各部分は 255 バイト以下。`files` も含めて 1 回だけ現れること。
- 親は、ディレクトリの項目、`/`、`/tmp`、`files` のために作られたディレクトリの
  どれかであること。シンボリックリンクは親になれません。
- `mode` は種類のビットと権限 0o7777 だけを持つこと。シンボリックリンクの権限は
  0o777 で、行き先は NUL を含まない 1〜4095 バイト。ディレクトリは中身を持たないこと。
- 同じ `inode` を持つ項目は、同じ種類のファイルかシンボリックリンクで、権限・時刻・
  中身が同じであること。
- 項目は 1,048,576 個まで、1 つあたり 128 MiB まで、中身は合わせて 256 MiB まで
  （ハードリンクのまとまりは 1 回だけ数えます）。

## エラー

ゲストが終わったときやシグナルで止まったときは、`exited` が resolve します。
エミュレータ自身のエラーのときは、`PaludariumError` で reject します。`kind` は
`"unimplemented"`・`"internal"`・`"invalid-program"`・`"host"` のどれかで、
わかっていれば、命令のアドレス（`rip`）、命令の `bytes`、`syscall` の番号も持っています。
Worker が trap したときは、共有のランタイム全体を捨てます。捨てた Worker が
ロックを持っていたかもしれないためです。このエラーは、Worker が trap したときの共有メモリの
大きさ（バイト数、`memoryBytes`）と、launcher の起動時のヒープの確保の結果（`heapReserve`。
確保しなかったときは null。設計の判断を参照）も持っています。

## ブラウザで必要なもの

- `SharedArrayBuffer` と module Worker。
- ページ、`paludarium.wasm`、パッケージの `.mjs` を同じ origin から配り、
  `Cross-Origin-Opener-Policy: same-origin` と
  `Cross-Origin-Embedder-Policy: require-corp` を付けてください。ヘッダーを付けられない
  ホストでは、このサイトのように
  [coi-serviceworker](https://github.com/gzuidhof/coi-serviceworker) のような
  service worker で足せます。
- パッケージのファイルは、そのまま配ってください。launcher は `index.mjs` からの相対パスで
  Worker を起動するので、バンドラーで中に取り込んだり名前を変えたりしてはいけません。

## JIT

`jit: true` にすると、paludarium は、レジスタだけを使う x86-64 の命令のまとまりを、
ゲストの Worker の中で WebAssembly のモジュールに変換して、取っておきます。短いまとまりと、スレッドが一度しか
実行しないコードは変換しません。それらとそれ以外はインタプリタで動き、結果は同じです。測った Node.js の実行では、probe の
プログラム全体が、JIT ありで約 21 % 速くなりました。
[テストと検証](../design/quality#jit-and-the-interpreter) を見てください。
