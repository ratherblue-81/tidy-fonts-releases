#!/usr/bin/env node
// 앱 업데이트 꾸러미 만들기: latest.json(버전·파일 해시)을 만들고 Ed25519 열쇠로 서명한다(latest.json.sig, 16진).
// 앱(core/src/update.rs)은 서명과 해시가 맞을 때만 새 판을 설치한다.
//
// 사용:
//   node tools/release.mjs keygen                      열쇠 만들기(한 번만). 공개 열쇠(16진)를 core/src/update.rs PUBKEYS에 넣는다.
//   node tools/release.mjs pubkey                      공개 열쇠 보기
//   node tools/release.mjs make <버전> <출력폴더> [--mac 파일] [--win 파일] [--notes-ko 글] [--notes-en 글]
//        [--notes-mac-ko 글] [--notes-mac-en 글] [--notes-win-ko 글] [--notes-win-en 글] [--base URL]
//   바뀐 점은 고객이 읽는 쉬운 문장으로, 그 플랫폼에 있는 기능만(docs/업데이트.md '바뀐 점 쓰는 법').
//   node tools/release.mjs verify <폴더>               서명·해시 다시 확인
// 비밀 열쇠: ~/.config/tidy-fonts/update-ed25519.pem (권한 600, 저장소에 넣지 않음). TIDY_UPDATE_KEY로 다른 곳을 가리킬 수 있다.
// 잃어버리면 이미 깔린 앱에 업데이트를 보낼 수 없다. 백업은 Ed 몫(암호 관리자 등).
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const KEY = process.env.TIDY_UPDATE_KEY || path.join(os.homedir(), '.config/tidy-fonts/update-ed25519.pem');
const DEFAULT_BASE = 'https://github.com/ratherblue-81/tidy-fonts-releases/releases/download';
const die = (m) => { console.error(m); process.exit(1); };

function loadKey() {
  if (!fs.existsSync(KEY)) die(`열쇠 없음: ${KEY} (먼저 keygen)`);
  return crypto.createPrivateKey(fs.readFileSync(KEY));
}
function pubHex(priv) {
  const jwk = crypto.createPublicKey(priv).export({ format: 'jwk' });
  return Buffer.from(jwk.x, 'base64url').toString('hex');
}
function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}
const SAFE = /^[A-Za-z0-9._-]{1,100}$/;

const [cmd, ...args] = process.argv.slice(2);
if (cmd === 'keygen') {
  if (fs.existsSync(KEY)) die(`이미 있음: ${KEY} (덮어쓰지 않음)`);
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.mkdirSync(path.dirname(KEY), { recursive: true, mode: 0o700 });
  fs.writeFileSync(KEY, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  console.log(`만듦: ${KEY}\n공개 열쇠: ${pubHex(privateKey)}`);
} else if (cmd === 'pubkey') {
  console.log(pubHex(loadKey()));
} else if (cmd === 'make') {
  const [version, out, ...rest] = args;
  if (!/^\d+\.\d+\.\d+$/.test(version || '')) die('버전은 1.2.3 꼴');
  if (!out) die('출력 폴더가 필요함');
  const opt = {};
  for (let i = 0; i < rest.length; i += 2) opt[rest[i].replace(/^--/, '')] = rest[i + 1];
  const base = (opt.base || DEFAULT_BASE).replace(/\/$/, '');
  const files = {};
  fs.mkdirSync(out, { recursive: true });
  for (const plat of ['mac', 'win']) {
    if (!opt[plat]) continue;
    const name = path.basename(opt[plat]);
    if (!SAFE.test(name)) die(`파일 이름은 영문·숫자·._-만: ${name}`);
    const dest = path.join(out, name);
    if (path.resolve(opt[plat]) !== path.resolve(dest)) fs.copyFileSync(opt[plat], dest);
    const url = opt.base ? `${base}/${name}` : `${base}/v${version}/${name}`;
    files[plat] = { name, url, sha256: sha256(dest), size: fs.statSync(dest).size };
    // 플랫폼별 바뀐 점(12-18 Ed "알아보게 써야지"): 있으면 그 플랫폼 앱은 이것을 보여 준다(0.1.9 앱부터 읽음, 옛 앱은 아래 공통 notes)
    const pk = plat === 'mac' ? 'mac' : 'win';
    if (opt[`notes-${pk}-ko`] || opt[`notes-${pk}-en`]) files[plat].notes = { ko: opt[`notes-${pk}-ko`] || '', en: opt[`notes-${pk}-en`] || '' };
  }
  if (!Object.keys(files).length) die('--mac 또는 --win 파일이 하나는 있어야 함');
  const manifest = {
    app: 'tidy-fonts',
    version,
    date: new Date().toISOString().slice(0, 10),
    notes: { ko: opt['notes-ko'] || '', en: opt['notes-en'] || '' },
    files,
  };
  const body = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
  const sig = crypto.sign(null, body, loadKey()).toString('hex');
  fs.writeFileSync(path.join(out, 'latest.json'), body);
  fs.writeFileSync(path.join(out, 'latest.json.sig'), sig + '\n');
  console.log(`만듦: ${out}/latest.json, latest.json.sig\n` + JSON.stringify(manifest, null, 2));
} else if (cmd === 'verify') {
  const dir = args[0] || die('폴더가 필요함');
  const body = fs.readFileSync(path.join(dir, 'latest.json'));
  const sig = Buffer.from(fs.readFileSync(path.join(dir, 'latest.json.sig'), 'utf8').trim(), 'hex');
  const pub = crypto.createPublicKey(loadKey());
  if (!crypto.verify(null, body, pub, sig)) die('서명 틀림');
  const m = JSON.parse(body);
  for (const [plat, f] of Object.entries(m.files)) {
    const p = path.join(dir, f.name);
    if (fs.existsSync(p) && sha256(p) !== f.sha256) die(`${plat} 해시 틀림`);
  }
  console.log(`맞음: ${m.version} (${Object.keys(m.files).join(', ')})`);
} else {
  die('사용: keygen | pubkey | make <버전> <폴더> [--mac f] [--win f] | verify <폴더>');
}
