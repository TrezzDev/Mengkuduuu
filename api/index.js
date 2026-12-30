import { neon } from '@neondatabase/serverless';
import { handleUpload } from '@vercel/blob/client';
import { head, del } from '@vercel/blob';
import crypto from 'node:crypto';

const E = process.env, DEV = 'TrezzNotSmart';
let sql, ready;
const q = (s, a = []) => (sql ??= neon(E.DATABASE_URL)).query(s, a);
async function init() {
  await q('CREATE TABLE IF NOT EXISTS users(id serial PRIMARY KEY,name text,pass text,dev boolean DEFAULT false)');
  await q('CREATE UNIQUE INDEX IF NOT EXISTS users_name ON users(lower(name))');
  await q('CREATE TABLE IF NOT EXISTS apps(id serial PRIMARY KEY,uid int,name text,descr text,logo text,apk text,shots text,hash text,size bigint,ok boolean,trust boolean,dl int DEFAULT 0,updated timestamptz DEFAULT now())');
  await q('CREATE TABLE IF NOT EXISTS reviews(app int,uid int,rate int,body text,at timestamptz DEFAULT now(),PRIMARY KEY(app,uid))');
  await q("INSERT INTO users(name,pass,dev) VALUES($1,'',true) ON CONFLICT DO NOTHING", [DEV]);
}

const h = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const hmac = s => crypto.createHmac('sha256', E.DATABASE_URL + E.DEV_PASSWORD).update(s).digest('hex');
const eq = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const hashPw = (p, s = crypto.randomBytes(16).toString('hex')) => s + ':' + crypto.scryptSync(p, s, 32).toString('hex');
const rm = async a => { const x = a.filter(Boolean); if (x.length) await del(x); };
const TR = '<span class=tr>✔ Terpercaya</span>';
const btn = (act, label, ask, extra = '') => `<form method=post class=in ${ask ? `onsubmit="return confirm('Yakin hapus?')"` : ''}>${extra}<input type=hidden name=do value=${act}><button class=alt>${label}</button></form> `;

// Pastikan file berasal dari Blob milik situs ini dan diunggah oleh pengguna ini
async function own(url, uid) {
  const u = new URL(url), store = E.BLOB_READ_WRITE_TOKEN.split('_')[3].toLowerCase();
  if (!u.hostname.startsWith(store + '.') || !u.hostname.endsWith('.blob.vercel-storage.com') || !u.pathname.startsWith(`/${uid}/`)) throw Error('File tidak valid.');
  return head(url);
}
async function checkApk(url) {
  const r = await fetch(url), hash = crypto.createHash('sha256');
  let first, tail = '', found = false;
  for await (const c of r.body) {
    const b = Buffer.from(c); hash.update(b);
    first ??= b.subarray(0, 2).toString();
    const t = tail + b.toString('latin1');
    found ||= t.includes('AndroidManifest.xml'); tail = t.slice(-20);
  }
  if (first !== 'PK' || !found) throw Error('File itu bukan APK Android.');
  return hash.digest('hex');
}
async function cards(where, a = []) {
  const r = await q(`SELECT a.*,(SELECT round(avg(rate),1) FROM reviews WHERE app=a.id) r FROM apps a WHERE ${where} ORDER BY updated DESC`, a);
  return r.length ? `<div class=grid>${r.map(x => `<a class=card href="?p=app&id=${x.id}"><img src="${h(x.logo)}"><b>${h(x.name)}</b><small>★ ${x.r || '-'}, ${x.dl} unduhan${x.ok ? '' : ', menunggu'}</small>${x.trust ? TR : ''}</a>`).join('')}</div>` : '<p>Belum ada aplikasi.</p>';
}

export default async function handler(req, res) {
  const missing = ['DATABASE_URL', 'BLOB_READ_WRITE_TOKEN', 'DEV_PASSWORD'].filter(k => !E[k]);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (missing.length) return res.end('Environment variable belum diisi: ' + missing.join(', '));
  await (ready ??= init());

  const go = (url, m) => { res.statusCode = 303; res.setHeader('Location', m ? `${url}${url.includes('?') ? '&' : '?'}m=${encodeURIComponent(m)}` : url); res.end(); };
  const cookie = (v, age) => res.setHeader('Set-Cookie', `s=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`);
  const p = String(req.query.p || 'home'), id = parseInt(req.query.id) || 0;
  const [uid, exp, sig] = (/(?:^|; )s=([^;]+)/.exec(req.headers.cookie || '')?.[1] || '').split('.');
  const me = sig && +exp > Date.now() && eq(hmac(`${uid}.${exp}`), sig) ? (await q('SELECT * FROM users WHERE id=$1', [uid]))[0] : null;
  let app = id ? (await q('SELECT a.*,u.name author FROM apps a JOIN users u ON u.id=a.uid WHERE a.id=$1', [id]))[0] : null;
  const mine = app && me && (me.dev || app.uid === me.id);
  if (app && !app.ok && !mine) app = null;

  if (req.method === 'POST') {
    try {
      if (req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) throw Error('Ditolak.');
      const B = req.body || {}, act = B.do;
      if (p === 'upload') {
        return res.json(await handleUpload({ body: B, request: req, onBeforeGenerateToken: async path => {
          if (!me || !path.startsWith(me.id + '/')) throw Error('Masuk dulu.');
          const apk = path.endsWith('.apk');
          return { addRandomSuffix: true, maximumSizeInBytes: (apk ? 200 : 5) * 1048576, allowedContentTypes: apk ? ['application/vnd.android.package-archive'] : ['image/jpeg', 'image/png', 'image/webp'] };
        } }));
      }
      if (act === 'login' || act === 'register') {
        const n = String(B.u || '').trim(), pw = String(B.pw || '');
        if (act === 'register') {
          if (!/^\w{3,20}$/.test(n) || pw.length < 6) throw Error('Username 3-20 huruf/angka, password minimal 6.');
          const r = await q('INSERT INTO users(name,pass) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id', [n, hashPw(pw)]);
          if (!r.length) throw Error('Username sudah dipakai.');
        }
        const u = (await q('SELECT * FROM users WHERE lower(name)=lower($1)', [n]))[0];
        if (!u || !(u.dev ? eq(hmac(pw), hmac(E.DEV_PASSWORD)) : eq(hashPw(pw, u.pass.split(':')[0]), u.pass))) throw Error('Username atau password salah.');
        const v = `${u.id}.${Date.now() + 6048e5}`;
        cookie(`${v}.${hmac(v)}`, 604800); return go('/');
      }
      if (act === 'logout') { cookie('', 0); return go('/'); }
      if (!me) return go('/?p=login', 'Masuk atau daftar dulu.');
      if (act === 'save') {
        if (id && !mine) throw Error('Tidak diizinkan.');
        const name = String(B.name || '').trim().slice(0, 60), descr = String(B.descr || '').trim();
        if (!name || !descr) throw Error('Nama dan deskripsi wajib.');
        if (!app && !(B.logo && B.apk && B.shots)) throw Error('Logo, APK, dan foto wajib.');
        let { logo, apk, hash, size } = app || {}, shots = JSON.parse(app?.shots || '[]');
        const old = [];
        if (B.logo) { await own(B.logo, me.id); old.push(logo); logo = B.logo; }
        if (B.shots) { const n = JSON.parse(B.shots).slice(0, 6); for (const u of n) await own(u, me.id); old.push(...shots); shots = n; }
        if (B.apk) { size = (await own(B.apk, me.id)).size; hash = await checkApk(B.apk); old.push(apk); apk = B.apk; }
        const ok = me.dev ? (app ? app.ok : true) : false, trust = me.dev && app ? app.trust : false;
        const v = [name, descr, logo, apk, JSON.stringify(shots), hash, size, ok, trust];
        let nid = id;
        if (app) await q('UPDATE apps SET name=$1,descr=$2,logo=$3,apk=$4,shots=$5,hash=$6,size=$7,ok=$8,trust=$9,updated=now() WHERE id=$10', [...v, id]);
        else nid = (await q('INSERT INTO apps(name,descr,logo,apk,shots,hash,size,ok,trust,uid) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id', [...v, me.id]))[0].id;
        await rm(old);
        return go('/?p=app&id=' + nid, ok ? 'Tersimpan.' : 'Menunggu persetujuan developer.');
      }
      if (!app) throw Error('Aplikasi tidak ditemukan.');
      if (act === 'review' && app.ok) await q('INSERT INTO reviews(app,uid,rate,body) VALUES($1,$2,$3,$4) ON CONFLICT(app,uid) DO UPDATE SET rate=$3,body=$4,at=now()', [id, me.id, Math.min(5, Math.max(1, parseInt(B.rate) || 5)), String(B.body || '').slice(0, 500)]);
      if (act === 'delrev') await q('DELETE FROM reviews WHERE app=$1 AND uid=$2', [id, me.dev ? +B.uid : me.id]);
      if (act === 'delete' && mine) {
        await q('DELETE FROM reviews WHERE app=$1', [id]); await q('DELETE FROM apps WHERE id=$1', [id]);
        await rm([app.logo, app.apk, ...JSON.parse(app.shots)]);
        return go('/?p=mine', 'Aplikasi dihapus.');
      }
      if (act === 'approve' && me.dev) await q('UPDATE apps SET ok=true WHERE id=$1', [id]);
      if (act === 'trust' && me.dev) await q('UPDATE apps SET trust=NOT trust WHERE id=$1', [id]);
      return go('/?p=app&id=' + id);
    } catch (e) {
      if (p === 'upload') return res.status(400).json({ error: e.message });
      return go(`/?p=${encodeURIComponent(p)}&id=${id}`, e.message);
    }
  }

  if (p === 'dl' && app) { await q('UPDATE apps SET dl=dl+1 WHERE id=$1', [id]); return go(app.apk + '?download=1'); }

  let body = '<p>Halaman tidak ditemukan.</p>';
  if (p === 'login' || (p === 'form' && !me)) body = '<h2>Masuk atau daftar</h2><form method=post><input name=u placeholder=Username required><input name=pw type=password placeholder=Password required><button name=do value=login>Masuk</button> <button class=alt name=do value=register>Daftar</button></form>';
  else if (p === 'home') { const s = `%${req.query.q || ''}%`; body = await cards('ok AND (name ILIKE $1 OR descr ILIKE $1)', [s]); }
  else if (p === 'mine' && me) body = '<h2>Aplikasi saya</h2>' + await cards('uid=$1', [me.id]);
  else if (p === 'dev' && me?.dev) body = '<h2>Menunggu persetujuan</h2>' + await cards('NOT ok');
  else if (p === 'form' && (!id || mine)) {
    const need = app ? '' : 'required';
    body = `<h2>${app ? 'Update' : 'Ajukan'} APK</h2>${app ? '<p>File yang tidak dipilih tetap memakai yang lama.</p>' : ''}
<form method=post id=f><input type=hidden name=do value=save><input type=hidden name=logo><input type=hidden name=apk><input type=hidden name=shots>
<label>Logo<input type=file id=L accept="image/*" ${need}></label>
<label>Nama APK<input name=name maxlength=60 required value="${h(app?.name)}"></label>
<label>File APK (maks. 200 MB)<input type=file id=A accept=".apk,application/vnd.android.package-archive" ${need}></label>
<label>Deskripsi<textarea name=descr rows=5 required>${h(app?.descr)}</textarea></label>
<label>Foto isi aplikasi (maks. 6)<input type=file id=S accept="image/*" multiple ${need}></label>
<button>Kirim</button><p id=s></p></form>
<script type=module>
import {upload} from 'https://esm.sh/@vercel/blob@2/client';
const $=i=>document.getElementById(i), f=$('f'), s=$('s');
f.onsubmit=async e=>{
  e.preventDefault(); const b=f.querySelector('button'); b.disabled=true;
  const up=async(file,name,type)=>(await upload('${me.id}/'+name,file,{access:'public',handleUploadUrl:'/?p=upload',contentType:type,multipart:true,onUploadProgress:x=>s.textContent='Mengunggah '+name+' '+Math.round(x.percentage)+'%'})).url;
  const img=x=>up(x,'img.'+x.type.split('/')[1],x.type), v=f.elements;
  try{
    if($('L').files[0]) v.logo.value=await img($('L').files[0]);
    if($('A').files[0]) v.apk.value=await up($('A').files[0],(v.name.value.replace(/[^\\w-]+/g,'_')||'app')+'.apk','application/vnd.android.package-archive');
    const list=[]; for(const x of [...$('S').files].slice(0,6)) list.push(await img(x));
    if(list.length) v.shots.value=JSON.stringify(list);
    s.textContent='Memeriksa APK...'; f.submit();
  }catch(err){ s.textContent=err.message; b.disabled=false; }
};
</script>`;
  } else if (p === 'app' && app) {
    const revs = await q('SELECT r.*,u.name FROM reviews r JOIN users u ON u.id=r.uid WHERE app=$1 ORDER BY at DESC', [id]);
    const avg = revs.length ? (revs.reduce((t, r) => t + r.rate, 0) / revs.length).toFixed(1) : '-';
    body = `<div class=head><img src="${h(app.logo)}"><div><h2>${h(app.name)}</h2>oleh ${h(app.author)}<br>★ ${avg} (${revs.length} ulasan), ${app.dl} unduhan<br>${app.trust ? TR : ''}</div></div>
<p><a class=btn href="?p=dl&id=${id}">Download APK (${(app.size / 1048576).toFixed(1)} MB)</a>
<button class=alt onclick="const u=location.origin+'/?p=app&id=${id}';navigator.share?navigator.share({url:u}):prompt('Salin link:',u)">Bagikan</button></p>
${app.ok ? '' : '<p class=msg>Menunggu persetujuan developer.</p>'}
${mine ? `<a class="btn alt" href="?p=form&id=${id}">Update</a> ${btn('delete', 'Hapus', true)}` : ''}
${me?.dev ? (app.ok ? '' : btn('approve', 'Setujui')) + btn('trust', app.trust ? 'Cabut Terpercaya' : 'Beri Terpercaya') + `<a href="https://www.virustotal.com/gui/file/${app.hash}" target=_blank>Cek VirusTotal</a>` : ''}
<div class=shots>${JSON.parse(app.shots).map(u => `<img src="${h(u)}">`).join('')}</div>
<h3>Deskripsi</h3><p class=pre>${h(app.descr)}</p><h3>Rating dan komentar</h3>
${me ? (app.ok ? '<form method=post><select name=rate><option value=5>★★★★★<option value=4>★★★★<option value=3>★★★<option value=2>★★<option value=1>★</select><textarea name=body maxlength=500 placeholder="Tulis komentar"></textarea><button name=do value=review>Kirim ulasan</button></form>' : '') : '<p><a href="?p=login">Daftar atau masuk</a> untuk memberi rating dan komentar.</p>'}
${revs.map(r => `<p class=pre><b>${h(r.name)}</b> ${'★'.repeat(r.rate)}\n${h(r.body)}</p>${me && (me.dev || me.id === r.uid) ? btn('delrev', 'Hapus komentar', true, `<input type=hidden name=uid value=${r.uid}>`) : ''}`).join('')}`;
  }

  const og = p === 'app' && app ? `<meta property="og:title" content="${h(app.name)} di DuniaStore"><meta property="og:image" content="${h(app.logo)}">` : '';
  res.end(`<!doctype html><html lang=id><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>DuniaStore</title>${og}
<style>
:root{color-scheme:light dark;--g:#01875f}
body{font:15px system-ui,sans-serif;max-width:900px;margin:auto;padding:0 14px 40px;overflow-wrap:anywhere}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:12px 0;border-bottom:1px solid #8884}
header>a{font-size:21px;font-weight:700}header>form{flex:1;min-width:180px}nav{width:100%;display:flex;flex-wrap:wrap;gap:14px;align-items:center}
a{color:var(--g);text-decoration:none}
input,textarea,select{display:block;width:100%;box-sizing:border-box;padding:10px;margin:4px 0 10px;border:1px solid #8886;border-radius:10px;font:inherit}
header input{margin:0;border-radius:24px}
button,.btn{display:inline-block;background:var(--g);color:#fff;border:0;border-radius:20px;padding:9px 18px;font:inherit;cursor:pointer}
.alt{background:#8883;color:inherit}.in{display:inline}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(105px,1fr));gap:18px;margin-top:18px}
.card{display:flex;flex-direction:column;gap:4px;color:inherit}
.card img,.head img{width:100%;aspect-ratio:1;object-fit:cover;border-radius:22%}
.head{display:flex;gap:16px;align-items:center;margin-top:16px}.head img{width:90px}.head h2{margin:0}
.tr{display:inline-block;width:max-content;background:#1a73e8;color:#fff;border-radius:12px;padding:2px 8px;font-size:12px}
.shots{display:flex;gap:10px;overflow-x:auto;margin-top:16px}.shots img{height:320px;border-radius:12px}
.msg{background:#fc03;padding:10px;border-radius:10px}.pre{white-space:pre-wrap}
</style>
<header><a href="/">▶ DuniaStore</a><form action="/"><input type=search name=q placeholder="Cari APK" value="${h(req.query.q)}"></form>
<nav><a href="?p=form">Ajukan APK</a>${me ? `<a href="?p=mine">Aplikasi saya</a>${me.dev ? '<a href="?p=dev">Panel developer</a>' : ''}${h(me.name)} ${btn('logout', 'Keluar')}` : '<a href="?p=login">Masuk / Daftar</a>'}</nav></header>
${req.query.m ? `<p class=msg>${h(req.query.m)}</p>` : ''}${body}`);
}
