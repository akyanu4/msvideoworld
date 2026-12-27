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
    let m = t.match(/(?:youtube\.com\/(?:live\/|watch\?(?:.*&)?v=|embed\/|shorts\/)|youtu\.be\/)([\w-]{11})/);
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
  return { seal, open, parseStream, urls };
})();
