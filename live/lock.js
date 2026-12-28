/* Event links for MS Video World live streams.
   Event details (names, event, time, stream) are encrypted with the passcode
   (PBKDF2-SHA256 600k -> AES-GCM 256) and carried in the link after "#",
   which browsers never send to the server. */
window.MSVW = (() => {
  const ITER = 600000;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64u = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64u = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
  async function keyFor(code, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function seal(data, code) {
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await keyFor(code, salt), enc.encode(JSON.stringify(data))));
    const all = new Uint8Array(1 + 16 + 12 + ct.length);
    all[0] = 1; all.set(salt, 1); all.set(iv, 17); all.set(ct, 29);
    return b64u(all);
  }
  async function open(token, code) {
    const all = unb64u(token);
    if (all[0] !== 1 || all.length < 30) throw new Error('bad link');
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(17, 29) }, await keyFor(code, all.slice(1, 17)), all.slice(29));
    return JSON.parse(dec.decode(pt));
  }
  /* Accepts a YouTube video link or id, or a channel link or id (UC...). */
  function parseStream(text) {
    const t = (text || '').trim();
    let m = t.match(/(?:youtube\.com\/(?:live\/|watch\?(?:.*&)?v=|embed\/|shorts\/|video\/)|youtu\.be\/)([\w-]{11})/);
    if (m) return { kind: 'video', id: m[1] };
    m = t.match(/youtube\.com\/channel\/(UC[\w-]{22})/) || t.match(/^(UC[\w-]{22})$/);
    if (m) return { kind: 'channel', id: m[1] };
    if (/^[\w-]{11}$/.test(t)) return { kind: 'video', id: t };
    return null;
  }
  function urls(s) {
    if (!s || !/^[\w-]{11,24}$/.test(s.id || '')) return null;
    if (s.kind === 'channel') return { embed: 'https://www.youtube.com/embed/live_stream?channel=' + s.id + '&autoplay=1&rel=0&playsinline=1', watch: 'https://www.youtube.com/channel/' + s.id + '/live' };
    return { embed: 'https://www.youtube.com/embed/' + s.id + '?autoplay=1&rel=0&playsinline=1&fs=1', watch: 'https://www.youtube.com/watch?v=' + s.id };
  }
  /* Short links (version 2): "groom|bride|event|time|stream" with an 8-byte salt.
     event is an index into EVENTS, time is minutes since 2026-01-01 in base 36 (local time, as typed),
     stream is a video id, or "c" + channel id. */
  const EVENTS = ['', 'Nikah', 'Valima', 'Reception', 'Mehndi', 'Haldi', 'Engagement', 'Wedding'];
  const T0 = Date.UTC(2026, 0, 1) / 60000;
  const clean = x => String(x || '').replace(/\|/g, '/').trim();
  async function sealShort(ev, code) {
    const i = Math.max(0, EVENTS.indexOf(ev.e || ''));
    let t = '';
    if (ev.wRaw) { const m = ev.wRaw.match(/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)/); if (m) t = (Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5]) / 60000 - T0).toString(36); }
    const st = ev.s.kind === 'channel' ? 'c' + ev.s.id : ev.s.id;
    const salt = crypto.getRandomValues(new Uint8Array(8)), iv = crypto.getRandomValues(new Uint8Array(12));
    const body = [clean(ev.g), clean(ev.b), i, t, st].join('|');
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await keyFor(code, salt), enc.encode(body)));
    const all = new Uint8Array(1 + 8 + 12 + ct.length);
    all[0] = 2; all.set(salt, 1); all.set(iv, 9); all.set(ct, 21);
    return b64u(all);
  }
  const fmtTime = t => { if (!t) return ''; const ms = (parseInt(t, 36) + T0) * 60000; if (!isFinite(ms)) return '';
    return new Date(ms).toLocaleString('en-IN', { timeZone: 'UTC', weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' }); };
  async function openAny(token, code) {
    const all = unb64u(token);
    if (all[0] === 1) return open(token, code);
    if (all[0] !== 2 || all.length < 22) throw new Error('bad link');
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(9, 21) }, await keyFor(code, all.slice(1, 9)), all.slice(21));
    const [g, b, i, t, st] = dec.decode(pt).split('|');
    const s = st && st[0] === 'c' && st.length > 20 ? { kind: 'channel', id: st.slice(1) } : { kind: 'video', id: st };
    return { g, b, e: EVENTS[+i] || '', w: fmtTime(t), s };
  }
  return { seal, open, openAny, sealShort, parseStream, urls, EVENTS };
})();
