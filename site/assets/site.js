// Interactive parts of the home page and small helpers for the manual. No dependencies, no build step.
{
const JA = document.documentElement.lang === 'ja';
const t = (en, ja) => JA ? ja : en;
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const still = matchMedia('(prefers-reduced-motion: reduce)');
const press = (buttons, on) => buttons.forEach(b => b.setAttribute('aria-pressed', b === on));

/* ---- Copy buttons ---- */
$$('.code').forEach(box => {
  const b = document.createElement('button');
  b.className = 'copy'; b.type = 'button'; b.textContent = t('Copy', 'コピー');
  b.onclick = async () => {
    try { await navigator.clipboard.writeText($('pre', box).textContent.trim()); b.textContent = t('Copied', 'コピー済み'); }
    catch { b.textContent = t('Select it', '選択してください'); getSelection().selectAllChildren($('pre', box)); }
    setTimeout(() => b.textContent = t('Copy', 'コピー'), 1800);
  };
  box.append(b);
});

/* ---- Hero: every executable file in the official image, and the one that is left ---- */
const cells = $('#cells');
if (cells) {
  const KEEP = '/usr/sbin/nginx', files = window.EXECUTABLES;
  // Keep nginx near the middle so that the last square does not sit on an edge
  const list = files.filter(f => f !== KEEP); list.splice(228, 0, KEEP);
  const use = {
    bash: t('a shell', 'シェル'), dash: t('a shell', 'シェル'), curl: t('downloads the next stage', '次の段階をダウンロードできる'),
    apt: t('installs more tools', '道具を追加できる'), 'apt-get': t('installs more tools', '道具を追加できる'), dpkg: t('installs packages', 'パッケージを入れられる'),
    perl: t('a full scripting language', 'スクリプト言語'), base64: t('unpacks hidden payloads', '隠したコードを復元できる'), chmod: t('makes a file executable', 'ファイルを実行可能にできる'),
    su: t('setuid: switches user', 'setuid：ユーザーを切り替える'), mount: t('setuid: mounts filesystems', 'setuid：マウントできる'), passwd: t('setuid: changes passwords', 'setuid：パスワードを変える'),
    openssl: t('opens encrypted connections', '暗号化通信を開ける'), tar: t('unpacks archives', 'アーカイブを展開できる'), nginx: t('the web server itself', 'Webサーバ本体') };
  cells.innerHTML = list.map((f, i) => `<i data-i="${i}" ${f === KEEP ? 'class="keep"' : ''} style="--d:${(i * 7919 % 450) * 2}ms"></i>`).join('');
  const num = $('#num'), txt = $('#numtext'), buttons = $$('#imgs button');
  let off = false, timer;
  const summary = () => {
    num.textContent = off ? 1 : files.length;
    txt.innerHTML = off ? t('executable file in <code>hardbase/nginx</code>', '個の実行ファイル<code>hardbase/nginx</code>')
      : t('executable files in <code>nginx:1.29-trixie</code>', '個の実行ファイル<code>nginx:1.29-trixie</code>');
  };
  const set = v => { off = v; cells.classList.toggle('off', v); press(buttons, buttons[+v]); summary(); };
  buttons.forEach((b, i) => b.onclick = () => { clearTimeout(timer); set(!!i); });
  const point = e => {
    const c = document.elementFromPoint(e.clientX, e.clientY)?.closest('#cells i');
    $('#cells .on')?.classList.remove('on');
    if (!c) return summary();
    c.classList.add('on');
    const f = list[c.dataset.i], u = use[f.split('/').pop()], gone = off && f !== KEEP;
    txt.innerHTML = `<code>${esc(f)}</code>${gone ? t('not in the HardBase image', 'HardBaseのイメージにはない') : u && /bin\//.test(f) ? u : t('can be executed', '実行できる')}`;
  };
  cells.addEventListener('pointermove', point); cells.addEventListener('pointerdown', point);
  cells.addEventListener('pointerleave', () => { $('#cells .on')?.classList.remove('on'); summary(); });
  if (still.matches) set(true); else { set(false); timer = setTimeout(() => set(true), 1500); }
}

/* ---- Attack simulator. Columns: official image, HardBase, HardBase with ENFORCE.
   Columns 1 and 2 were measured with a test program inside nginx:1.29-trixie (docker run defaults, uid 101) and
   hardbase/nginx (compose settings); column 3 follows tests/enforce, which CI runs. ---- */
const sim = $('#sim');
if (sim) {
  const OK = 4, IMG = 1, SET = 2, KERN = 3;
  const eperm = 'operation not permitted';
  const moves = [
    { n: t('Start a shell', 'シェルを起動する'), c: 'execve("/bin/sh", ["-c", "id"])',
      r: [[OK, 'uid=101(nginx) gid=101(nginx) groups=101(nginx)'], [IMG, 'no such file or directory'], [IMG, 'no such file or directory']],
      e: ['high', 'exec', 'execution of /bin/sh (no such file or directory)', 'image'],
      w: t('There is no shell in the image.', 'イメージにシェルがありません。') },
    { n: t('Run curl', 'curlを実行する'), c: 'execve("/usr/bin/curl")',
      r: [[OK, 'curl 8.14.1 (x86_64-pc-linux-gnu) …'], [IMG, 'no such file or directory'], [IMG, 'no such file or directory']],
      e: ['high', 'exec', 'execution of /usr/bin/curl (no such file or directory)', 'image'],
      w: t('There is no download tool in the image.', 'イメージにダウンロード用の道具がありません。') },
    { n: t('Change the website', 'サイトを書き換える'), c: 'open("/usr/share/nginx/html/x.html", O_CREAT)',
      r: [[5, 'permission denied'], [SET, 'read-only file system'], [SET, 'read-only file system']],
      e: ['medium', 'file', 'file write outside writable: /usr/share/nginx/html/x.html (read-only file system)', 'image'],
      w: t('The root filesystem is read-only.', 'ルートファイルシステムが読み取り専用です。') },
    { n: t('Drop a program and run it', 'プログラムを置いて実行する'), c: 'write("/tmp/x")  →  ok\nexecve("/tmp/x")',
      r: [[OK, t('ok, the program runs', 'ok（プログラムが動く）')], [SET, 'permission denied'], [SET, 'permission denied']],
      e: ['high', 'exec', 'execution of /tmp/x (permission denied)', 'image'],
      w: t('The file lands in /tmp, but /tmp is mounted noexec.', '/tmpには書き込めますが、/tmpはnoexecでマウントされています。') },
    { n: t('Call out to the internet', '外部へ通信する'), c: 'connect(203.0.113.7:443)',
      r: [[OK, 'connected'], [OK, 'connected'], [KERN, eperm]],
      e: ['critical', 'network', 'outbound connection to 203.0.113.7:443/tcp', 'policy'],
      w: t('The policy of nginx lists no internet destination, so the kernel refuses the connection.', 'nginxのポリシーに外部の宛先がないため、カーネルが接続を拒否します。') },
    { n: t('Open a back door port', '裏口のポートを開く'), c: 'listen(0.0.0.0:4444)',
      r: [[OK, 'listening'], [OK, 'listening'], [KERN, eperm]],
      e: ['critical', 'network', 'listening on port 4444/tcp', 'policy'],
      w: t('The policy allows port 8080 only.', 'ポリシーが許可するのは8080番だけです。') }];
  const modes = [t('Official image', '公式イメージ'), 'HardBase', t('HardBase with blocking', 'HardBase＋遮断')];
  const got = r => r[0] === OK, word = r => got(r) ? t('Works', '成功') : t('Stopped', '阻止');
  $('#grid').innerHTML = `<thead><tr><th scope="col">${t('The attacker tries to', '攻撃者の行動')}</th>${modes.map(m => `<th scope="col">${m}</th>`).join('')}</tr></thead><tbody>` +
    moves.map((m, i) => `<tr><th scope="row">${m.n}</th>${m.r.map((r, j) => `<td><button type="button" data-i="${i}" data-j="${j}" class="${got(r) ? 'ok' : ''}" aria-label="${m.n}, ${modes[j]}: ${word(r)}">${word(r)}</button></td>`).join('')}</tr>`).join('') +
    `</tbody><tfoot><tr><th scope="row">${t('Attempts that work', '成功した数')}</th>${modes.map((_, j) => `<td><strong>${moves.filter(m => got(m.r[j])).length}</strong>${t('of 6', '／6')}</td>`).join('')}</tr></tfoot>`;
  const gates = $$('#track div'), dot = $('#dot');
  const X = [10, 30, 50, 70, 90];
  const show = (i, j) => {
    const m = moves[i], [stop, out] = m.r[j], ok = stop === OK;
    press($$('#grid button'), $(`#grid button[data-i="${i}"][data-j="${j}"]`));
    gates.forEach((g, k) => g.className = k === 0 ? 'end' : k === 4 ? 'end' + (ok ? ' hit' : '')
      : (j === 0 || (k === KERN && j < 2) ? 'none' : '') + (k === stop ? ' stop' : ''));
    const end = ok ? X[4] : stop === 5 ? 82 : X[stop] - 4;
    if (still.matches || !dot.animate) dot.style.left = end + '%';
    else { dot.getAnimations().forEach(a => a.cancel()); dot.style.left = end + '%'; dot.animate([{ left: '10%' }, { left: end + '%' }], { duration: 250 + end * 9, easing: 'cubic-bezier(.3,0,.2,1)' }); }
    $('#verdict').textContent = ok ? t('It works.', '成功します。') : t('Stopped', '阻止しました') + (stop === IMG ? t(' by the image.', '：イメージ') : stop === SET ? t(' by the container settings.', '：コンテナ設定') : stop === KERN ? t(' by the kernel checks.', '：カーネルの検査') : t(' by file ownership.', '：ファイルの所有者'));
    $('#why').textContent = j === 0
      ? (ok ? t('Nothing in the image or in Docker’s default settings prevents it.', 'イメージにもDockerの既定の設定にも、止めるものがありません。')
            : t('The worker process does not own the web files. A process running as root in this container could change them.', 'workerプロセスはWebのファイルの所有者ではないためです。このコンテナのrootなら書き換えられます。'))
      : ok ? (i === 4 ? t('The image cannot prevent this. Set ENFORCE to block it. Databases on the internal network have no route out in either case.', 'イメージだけでは防げません。ENFORCEの設定で遮断できます。internalネットワーク上のデータベースは、設定によらず外へ出られません。')
                      : t('The port opens, but Docker does not publish it outside the host. Set ENFORCE to refuse it.', 'ポートは開きますが、ホストの外には公開されません。ENFORCEの設定で拒否できます。'))
      : m.w;
    $('#term').innerHTML = `<s>${esc(m.c)}</s>\n${esc(out)}`;
    const ev = $('#ev');
    if (j === 2) ev.innerHTML = `<s>${t('sentinel sends to syslog and your SIEM:', 'sentinelがsyslogとSIEMへ送る内容：')}</s>\n${esc(`"type":"detection.policy_violation"\n"severity":"${m.e[0]}"  "rule":"policy-${m.e[1]}"\n"message":"Blocked in nginx: ${m.e[2]}"\n"blocked_by":"${m.e[3]}"`)}`;
    else ev.innerHTML = `<s>${j ? t('Not reported in this mode, unless you add Falco. Its rules exist, but we have not yet seen them fire on live traffic.', 'この設定では通知されません。Falcoを追加すると検知の対象になりますが、実際の発報は未確認です。') : t('Nobody is told.', '誰にも通知されません。')}</s>`;
  };
  $('#grid').onclick = e => { const b = e.target.closest('button'); if (b) show(+b.dataset.i, +b.dataset.j); };
  show(4, 2);
}

/* ---- Map of the example: one set of nodes and edges, two layouts ---- */
const map = $('#map');
if (map) {
  const names = {
    client: [t('Client', '利用者'), ''], nginx: ['nginx', 'base-glibc'], web: [t('Web app', 'Webアプリ'), 'base-static'], db: ['PostgreSQL', 'base-glibc'], redis: ['Redis', 'base-glibc'],
    kernel: [t('Kernel checks', 'カーネルの検査'), t('policies of all four services', '4つのサービスのポリシー')], docker: ['Docker Engine', ''], enforcer: ['enforcer', t('reads Docker', 'Dockerを読む')], sentinel: ['sentinel', t('sends logs', 'ログを送る')], siem: ['syslog / SIEM', ''] };
  const watched = t('Monitored: all four services', '監視対象：4つのサービスすべて');
  const wide = { box: '0 -28 1240 536', w: 132, h: 58,
    at: { client: [80, 130], nginx: [345, 130], web: [590, 130], db: [800, 85], redis: [950, 185], kernel: [648, 325, 738], docker: [345, 470], enforcer: [590, 470], sentinel: [835, 470], siem: [1155, 470, 150] },
    watch: [214, -20, 828, 286], zones: [[240, 42, 440, 200, 'frontend', 256, 230], [500, 28, 530, 226, t('backend: no way out', 'backend：外部へ出られない'), 762, 242]],
    e: { cn: 'M146 130H279', nw: 'M411 130H524', wd: 'M656 122L734 96', wr: 'M656 142L884 180', nk: 'M345 159V296', wk: 'M590 159V296', dk: 'M750 114V296', rk: 'M985 214V296', ke: 'M590 354V441', de: 'M411 470H524', es: 'M656 470H769', sm: 'M901 470H1080' }, x: [345, 281] };
  const tall = { box: '0 -44 380 726', w: 104, h: 50,
    at: { client: [80, -14], nginx: [80, 132], web: [80, 236], db: [204, 332], redis: [312, 332], kernel: [190, 428, 348], docker: [72, 532], enforcer: [190, 532], sentinel: [308, 532], siem: [308, 652, 124] },
    watch: [6, 42, 368, 336, 134], zones: [[16, 84, 144, 194, 'frontend', 92, 274], [24, 196, 344, 172, t('backend: no way out', 'backend：外部へ出られない'), 178, 218]],
    e: { cn: 'M80 11V107', nw: 'M80 157V211', wd: 'M132 236H204V307', wr: 'M132 230H312V307', nk: 'M28 132H20V403', wk: 'M80 261V403', dk: 'M204 357V403', rk: 'M312 357V403', ke: 'M190 453V507', de: 'M124 532H138', es: 'M242 532H256', sm: 'M308 557V627' }, x: [20, 390] };
  const flows = {
    request: { on: ['client', 'nginx', 'web', 'db', 'redis'], e: ['cn', 'nw', 'wd', 'wr'], s: [
      t('A request reaches nginx, the only service with a published port.', 'リクエストを受けるのは、ポートを公開しているnginxだけです。'),
      t('nginx may connect to the web app, and to nothing else.', 'nginxが接続できるのはWebアプリだけです。'),
      t('The web app may use PostgreSQL and Redis. Both sit on a network without a route to the internet.', 'WebアプリはPostgreSQLとRedisを使えます。どちらも外部への経路がないネットワークにあります。')] },
    attack: { on: ['client', 'kernel', 'enforcer', 'sentinel', 'siem'], bad: 'nginx', e: ['cn', 'nk', 'ke', 'es', 'sm'], x: 1, s: [
      t('An attacker takes over the nginx process through a bug and tries to call out.', '攻撃者がバグを突いてnginxのプロセスを乗っ取り、外部への通信を試みます。'),
      t('With ENFORCE on, the kernel compares the connection with the policy of nginx and refuses it.', 'ENFORCEを有効にすると、カーネルがnginxのポリシーと照合し、接続を拒否します。'),
      t('The enforcer passes the attempt to sentinel, which sends it to your SIEM.', 'enforcerが試みをsentinelへ渡し、sentinelがSIEMへ送ります。')] },
    exec: { on: ['docker', 'enforcer', 'sentinel', 'siem'], e: ['de', 'es', 'sm'], s: [
      t('Someone with access to the server runs docker exec on a container. It fails, because there is no shell.', 'サーバに入った誰かがdocker execを実行します。シェルがないため失敗します。'),
      t('The enforcer reads the event from Docker. It holds the Docker socket and accepts no connection.', 'enforcerがDockerからイベントを読み取ります。Dockerソケットを持つため、接続は一切受け付けません。'),
      t('sentinel reports it as high severity. This works in every mode, without ENFORCE or Falco.', 'sentinelが重要度highで通知します。ENFORCEやFalcoがなくても働きます。')] } };
  let flow = 'attack';
  const small = matchMedia('(max-width: 720px)');
  const draw = () => {
    const L = small.matches ? tall : wide, f = flows[flow];
    const node = id => { const [x, y, w = L.w] = L.at[id], [a, b] = id === 'client' && f.bad ? [t('Attacker', '攻撃者'), ''] : names[id];
      return `<g class="n ${f.bad === id ? 'bad' : f.on.includes(id) ? 'on' : ''}"><rect x="${x - w / 2}" y="${y - L.h / 2}" width="${w}" height="${L.h}" rx="8"/><text x="${x}" y="${y + (b ? -2 : 6)}"${L === tall ? ' style="font-size:14px"' : ''}>${a}</text>${b ? `<text class="s" x="${x}" y="${y + 17}">${b}</text>` : ''}</g>`; };
    const [wx, wy, ww, wh, wl = 16] = L.watch, ids = Object.keys(L.e).sort((a, b) => f.e.includes(a) - f.e.includes(b));
    map.innerHTML = `<svg viewBox="${L.box}" role="img" aria-label="${t('Map of the example', 'サンプルの構成図')}"><rect class="watch" x="${wx}" y="${wy}" width="${ww}" height="${wh}" rx="14"/><text class="wt" x="${wx + wl}" y="${wy + 26}">${watched}</text>` +
      L.zones.map(z => `<rect class="zone" x="${z[0]}" y="${z[1]}" width="${z[2]}" height="${z[3]}" rx="12"/>`).join('') +
      ids.map(k => `<path class="${f.e.includes(k) ? 'on' : ''}" d="${L.e[k]}"/>`).join('') +
      L.zones.map(z => `<text class="zt" x="${z[5]}" y="${z[6]}">${z[4]}</text>`).join('') +
      Object.keys(names).map(node).join('') +
      (f.x ? `<g transform="translate(${L.x})"><circle r="15" fill="#ff6b2c"/><path class="x" style="stroke:#111a17;stroke-width:4" d="M-6-6L6 6M6-6L-6 6"/></g>` : '') + '</svg>';
    $('#steps').innerHTML = f.s.map(s => `<li>${s}</li>`).join('');
    press($$('#flows button'), $(`#flows [data-f=${flow}]`));
  };
  $('#flows').onclick = e => { const b = e.target.closest('button'); if (b) { flow = b.dataset.f; draw(); } };
  small.addEventListener('change', draw);
  draw();
}

/* ---- Kubernetes: connections that k8s/base/network-policies.yaml allows. tests/k8s/run.sh tries them ---- */
const wires = $('#wires');
if (wires) {
  const internet = t('Internet', 'インターネット'), outside = t('Another namespace', 'ほかのnamespace'), webApp = t('Web app', 'Webアプリ');
  const targets = ['nginx', webApp, 'PostgreSQL', 'Redis', internet];
  const from = { nginx: [webApp], [webApp]: ['PostgreSQL', 'Redis'], PostgreSQL: [], Redis: [], [outside]: ['nginx'] };
  const names = Object.keys(from);
  $('#from').innerHTML = names.map(n => `<button type="button">${n}</button>`).join('');
  const show = i => {
    const n = names[i], open = from[n];
    press($$('#from button'), $$('#from button')[i]);
    // Pods in other namespaces are not HardBase pods: these policies say nothing about their way out
    const list = targets.filter(x => x !== n && !(n === outside && x === internet));
    const count = open.length === 1 ? t('may connect to one service', '接続できるのは1つだけ') : open.length ? t(`may connect to ${open.length} services`, `接続できるのは${open.length}つだけ`) : t('may not connect to anything', 'どこにも接続できない');
    wires.innerHTML = `<div class="src">${n}<span>${count}</span></div><ul>` + list.map(x => `<li class="${open.includes(x) ? 'go' : ''}"><i class="w"></i><b>${x}</b><em>${open.includes(x) ? t('Gets through', '通る') : t('Refused', '拒否')}</em></li>`).join('') + '</ul>';
  };
  $('#from').onclick = e => { const b = e.target.closest('button'); if (b) show($$('#from button').indexOf(b)); };
  show(0);
}

/* ---- policy.yaml: what each entry does ---- */
const pol = $('#pol');
if (pol) {
  const P = [
    ['executables:\n  - /usr/sbin/nginx', t('nginx may run one program', 'nginxが実行できるプログラムは1つ'),
      t('The build fails if the image holds any other executable file.', 'ほかの実行ファイルがイメージにあると、ビルドが失敗します。'),
      t('Starting any other program is refused, also one the attacker brought along.', 'ほかのプログラムの起動は、攻撃者が持ち込んだものも含めて拒否します。')],
    ['writable:\n  - /tmp', t('nginx may write to /tmp only', 'nginxが書き込めるのは/tmpだけ'),
      t('Compose mounts everything else read-only, and /tmp without the right to execute.', 'ほかは読み取り専用でマウントし、/tmpからの実行も禁止します。'),
      t('Creating, writing or renaming a file anywhere else is refused.', 'ほかの場所でのファイルの作成、書き込み、名前の変更を拒否します。')],
    ['network:\n  listen: [8080/tcp]', t('nginx may accept traffic on port 8080', 'nginxが待ち受けるのは8080番だけ'),
      t('Only ports published in compose are reachable from outside the server.', 'サーバの外から届くのは、composeで公開したポートだけです。'),
      t('Opening any other port is refused.', 'ほかのポートでの待ち受けを拒否します。')],
    ['  connect:\n    - service: web\n      ports: [8080/tcp]', t('nginx may call port 8080 of internal services', 'nginxから内部への通信は8080番だけ'),
      t('The compose networks decide which containers can be reached at all.', '到達できるコンテナは、composeのネットワークで決まります。'),
      t('Any other port on a private address is refused. The kernel checks the port. Which container answers is decided by the network.', 'プライベートアドレスのほかのポートへの接続を拒否します。カーネルが見るのはポートで、相手のコンテナはネットワークで制限します。')],
    ['  egress: []', t('nginx never calls the internet', 'nginxはインターネットへ接続しない'),
      t('Put databases on an internal network: they have no route out.', 'データベースはinternalネットワークに置き、外への経路をなくします。'),
      t('Every outbound connection is refused. DNS lookups through Docker stay possible.', '外部への接続をすべて拒否します。Docker経由のDNSの名前解決は許可したままです。')]];
  pol.innerHTML = '<pre>image: nginx</pre>' + P.map((p, i) => `<button type="button" class="y" data-i="${i}">${esc(p[0])}</button>`).join('');
  const show = i => {
    press($$('.y', pol), $$('.y', pol)[i]);
    $('#uses').innerHTML = `<div class="big"><dt>${P[i][1]}</dt></div><div><dt>${t('Always', '常に')}</dt><dd>${P[i][2]}</dd></div><div><dt>${t('With ENFORCE on', 'ENFORCEを有効にしたとき')}</dt><dd>${P[i][3]}</dd></div><div><dt>${t('In make status', 'make statusで')}</dt><dd>${t('Shown next to what the running container can really do.', '動作中のコンテナが実際にできることと並べて表示します。')}</dd></div>`;
  };
  pol.onclick = e => { const b = e.target.closest('.y'); if (b) show(+b.dataset.i); };
  show(0);

  const kinds = [['exec', t('An unlisted program starts', '許可外のプログラムの起動')], ['file', t('A file is written elsewhere', '許可外の場所への書き込み')], ['network', t('An unlisted connection', '許可外の通信')]];
  const st = { exec: [1, 1], file: [1, 1], network: [1, 1] };
  $('#opts').innerHTML = kinds.map(([k, n]) => `<fieldset data-k="${k}"><legend>${n}</legend>` +
    [[t('Block', '遮断'), t('Allow', '許可')], [t('Notify', '通知'), t('Log only', 'ログのみ')]].map((p, a) => `<div class="seg">${p.map((x, v) => `<button type="button" data-a="${a}" data-v="${1 - v}">${x}</button>`).join('')}</div>`).join('') + '<output></output></fieldset>').join('');
  const paint = () => {
    for (const [k] of kinds) {
      const [b, n] = st[k], f = $(`[data-k=${k}]`);
      $$('button', f).forEach(x => x.setAttribute('aria-pressed', st[k][x.dataset.a] === +x.dataset.v));
      $('output', f).textContent = (b ? t('Refused and logged', '拒否してログに残し') : t('Happens and is logged', '実行させてログに残し')) + (n ? t(', sent to your SIEM.', '、SIEMへ送ります。') : t(', not sent.', '、送信はしません。'));
    }
    $('#out').textContent = 'on_violation:\n' + kinds.map(([k]) => `  ${(k + ':').padEnd(9)}{ action: ${st[k][0] ? 'block' : 'allow'}, notify: ${!!st[k][1]} }`).join('\n');
  };
  $('#opts').onclick = e => { const b = e.target.closest('button'); if (b) { st[b.closest('fieldset').dataset.k][b.dataset.a] = +b.dataset.v; paint(); } };
  paint();
}

/* ---- Manual: mark the section being read ---- */
const toc = $('.toc');
if (toc) {
  const links = $$('a', toc), secs = links.map(a => $(a.getAttribute('href')));
  const mark = () => { let n = 0; secs.forEach((s, i) => { if (s.getBoundingClientRect().top < 140) n = i; });
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) n = secs.length - 1;
    links.forEach((a, i) => a.classList.toggle('now', i === n)); };
  addEventListener('scroll', mark, { passive: true }); mark();
}
}
