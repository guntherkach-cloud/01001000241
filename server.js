// Yalvach GÖNÜLLÜ RÖLE (sade sürüm)
//
// Bu sunucu hiçbir zaman düz metin görmez: üzerinden geçen her şey telefonlarda uçtan uca
// şifrelenmiştir. Yaptığı işler (ana röleyle AYNI protokol, başka bir şey yok):
//   1. Posta kutuları: şifreli zarfları saklayıp iletir (POST /mailbox/:id, imzalı GET).
//   2. Canlı uyandırma: açık sohbet ekranına WebSocket ile "yeni mesaj" işareti (?listen=).
//   3. Ön anahtar paketleri ve tek kullanımlık ön anahtarlar (/prekeys/...).
//   4. İtibar oyları (/ratings).
//   5. Canlı dosya aktarım odaları (WebSocket ?code=).
//   6. İsteğe bağlı: S3 uyumlu depoya imzalı dosya bağlantıları (yalnızca kendi S3_* anahtarlarını
//      verirsen; verilmezse bu uçlar 503 döner, geri kalan her şey çalışır).
// YOK: yönetici paneli, kullanıcı sayacı, yükseltme kodları, FCM push. (Bunlar yalnızca ana röleye aittir.)
//
// Ortam değişkenleri: PORT (varsayılan 3000), STATE_FILE (kalıcı durum dosyası),
// TRUST_PROXY=false (önünde vekil/proxy YOKSA). Başka bir şey gerekmez.
// Not: Bu süreç düz http konuşur; internete açarken önüne TLS veren bir şey koy (Render, Caddy, nginx).
// Mesajlar RAM'de tutulur; STATE_FILE verirsen yeniden başlatmada da korunur.
const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');
// S3 (dosya depolama) İSTEĞE BAĞLI: paket kurulu değilse ya da S3_* verilmediyse dosya yükleme uçları 503 döner;
// mesajlaşma, ön anahtarlar, oylar ve canlı dosya aktarımı (WebSocket odaları) bundan etkilenmez.
let S3Client, DeleteObjectCommand, PutObjectCommand, GetObjectCommand, getSignedUrl;
try {
  ({ S3Client, DeleteObjectCommand, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3'));
  ({ getSignedUrl } = require('@aws-sdk/s3-request-presigner'));
} catch (_) { /* isteğe bağlı paketler kurulu değil */ }
const crypto = require('crypto');

// Last-resort safety net (job 2): this server is a single Node process serving every
// user at once, so ANY uncaught exception or unhandled promise rejection - even one
// triggered by a single unauthenticated request to one endpoint - would otherwise crash
// the whole process and drop every open WebSocket room/listener and all in-memory state
// for every user (see the "Known limitation" note above about what a restart wipes).
// The specific crash this was written for (GET /prekeys/:id throwing on a corrupted
// stored bundle) is now fixed at its root - see the POST handler's JSON validation and
// the pinned-signPublicKey check - but this stays as defense-in-depth against whatever
// the *next* oversight turns out to be. Trade-off, made deliberately: we log and keep
// serving everyone else rather than crash-and-restart, since a restart already wipes all
// state anyway (Render's free tier can sleep/restart on its own) - there's no "clean
// recovery" a restart buys us here that logging-and-continuing doesn't already cover.
process.on('uncaughtException', (err) => {
  console.error('[uncaughtException] server continuing despite:', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[unhandledRejection] server continuing despite:', reason);
});

// OPERATIONAL NOTE (not something this file's code can fix): this process itself speaks
// plain http:// - it has no TLS certificate handling of its own. That's fine as long as
// it's only ever reached through a host that terminates TLS in front of it (Render, and
// most PaaS providers, do this automatically for you) - but if this is ever run somewhere
// directly exposed to the internet without such a proxy in front, every request/response
// here (including mailbox pulls, prekey bundles, and the mailbox-pull signatures) would
// travel in the clear. Confirm your deployment target terminates TLS before relying on
// this in production.
const PORT = process.env.PORT || 3000;
const ROOM_TIMEOUT_MS = 5 * 60 * 1000; // abandon a file-transfer room if the 2nd peer never joins
const MAX_ROOM_CODE_LEN = 32;
// The device-to-device file-transfer relay (job 3's OTHER job - not to be confused with
// the mailbox `listen` socket) forwards whatever binary frames the two paired peers send
// each other, end-to-end encrypted, without ever looking inside them. The app itself
// chunks a file's plaintext at 1 MiB before encrypting each chunk into one WebSocket
// frame (see crypto/AesGcm.kt's CHUNK_SIZE + the sealed-frame overhead), so this cap
// gives real transfers comfortable headroom while still bounding how much memory/bandwidth
// one relayed frame can cost - previously the underlying `ws` library defaulted to no
// limit at all (100 MiB effectively unbounded per frame), which let either peer in a room
// push an arbitrarily large single frame through the relay.
const MAX_WS_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB per WebSocket frame, relay-wide

const MAX_ENVELOPE_BYTES = 128 * 1024; // 128 KB per message - plenty for text, not for files
const MAX_ITEMS_PER_MAILBOX = 500;
const MAILBOX_MESSAGE_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAILBOX_ID_RE = /^[a-f0-9]{64}$/;
const MAX_PREKEY_BUNDLE_BYTES = 8 * 1024; // headroom for the ML-KEM (~1.2KB) public key + classical keys + signatures
const MAX_ONETIME_UPLOAD_BYTES = 16 * 1024; // a batch of one-time prekeys at once
const MAX_ONETIME_POOL_SIZE = 100; // per user - plenty for a personal app, caps abuse

// --- Signed mailbox pulls (see job 6 above) ---
const PULL_AUTH_WINDOW_MS = 2 * 60 * 1000; // ±2 minutes clock-skew tolerance for `ts`
const PULL_NONCE_RETENTION_MS = PULL_AUTH_WINDOW_MS * 2; // keep seen nonces a bit longer than the accept window itself
// Both patterns below accept EITHER base64 alphabet (standard +/ with = padding, or
// URL-safe -_ without padding) since different client builds/platforms may use either,
// and Node's Buffer.from(str, 'base64') decodes both transparently anyway.
const PULL_NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/; // already alphabet-agnostic: no +//= in a 16+ byte nonce's charset either way
const PULL_SIG_RE = /^[A-Za-z0-9+/_-]+={0,2}$/; // standard OR URL-safe base64, optional padding
const ED25519_RAW_PUBKEY_BYTES = 32;
const ED25519_SIG_BYTES = 64;
// Fixed DER prefix for an Ed25519 SubjectPublicKeyInfo wrapping a raw 32-byte public key.
// (Node's crypto.createPublicKey has no "raw" import mode for OKP keys, so we build the
// minimal SPKI wrapper by hand: this prefix never changes because the only thing that
// varies between different Ed25519 public keys is the 32 raw bytes appended after it.)
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');


// --- File-transfer size cap for the R2/S3 upload flow (job 4 below) ---
// A presigned PUT URL from getSignedUrl() only signs *which* object key may be written and
// for how long - by itself it does not bound the size of what gets uploaded to it. Pinning
// ContentLength on the PutObjectCommand we sign forces the eventual PUT to send exactly that
// many bytes (a mismatched Content-Length header fails S3's signature check), so declaring
// an oversized length here is what actually stops someone from turning this bucket into an
// unbounded anonymous file drop.
const MAX_UPLOAD_BYTES = 200 * 1024 * 1024; // 200 MB - generous for chat file-sharing, bounds worst-case storage/cost per upload
const MAX_PRESIGN_REQUEST_BYTES = 256;
const PRESIGN_RATE_LIMIT = 20; // max presign-upload requests...
const PRESIGN_RATE_WINDOW_MS = 10 * 60 * 1000; // ...per mailboxId, per this many ms
const MAX_LISTEN_TOKEN_BYTES = 256;

// --- Per-mailbox delivery rate limit (job 8 below) ---
// POST /mailbox/:id is intentionally unauthenticated - see the big comment block near the
// top of this file for why (E2E encryption means the relay can't tell a real message from
// junk anyway, and requiring the SENDER to prove anything about the RECIPIENT's mailbox
// doesn't make sense). That's fine for the relay's own confidentiality, but it does mean
// nothing stopped one attacker from flooding a single victim's mailbox up to
// MAX_ITEMS_PER_MAILBOX with junk, at which point the victim's real contacts start getting
// "mailbox full" until the owner next opens the app and drains it - a real availability
// hit even though no content was ever exposed. This limit is deliberately keyed by the
// TARGET mailboxId, not the sender's IP (an IP-only limit doesn't help a victim who's
// simply popular - many different real contacts messaging the same mailbox - and doesn't
// stop an attacker spread across many IPs either).
const MAILBOX_POST_RATE_LIMIT = 60; // max deliveries into one mailbox...
const MAILBOX_POST_RATE_WINDOW_MS = 60 * 1000; // ...per this many ms - generous for bursts of real conversation, tight enough to blunt a flood well before MAX_ITEMS_PER_MAILBOX (500) is reached

// --- Global abuse limits (see job 9 below) ---
// A per-IP request budget applied to EVERY HTTP request, not just /redeem. Generous
// enough that a real app polling/publishing normally never gets near it, tight enough
// that a script hammering the server from one IP gets throttled quickly.
const GLOBAL_RATE_LIMIT = 120; // max HTTP requests...
const GLOBAL_RATE_WINDOW_MS = 10 * 1000; // ...per IP, per this many ms
// Same idea for WebSocket connections (file-transfer rooms + live listeners), which
// aren't covered by the HTTP request counter above since they're a single long-lived
// connection, not a stream of requests.
const WS_CONNECT_RATE_LIMIT = 30; // max new WebSocket connections...
const WS_CONNECT_RATE_WINDOW_MS = 10 * 1000; // ...per IP, per this many ms

// Hard ceiling on how many distinct mailboxIds this server will track data for at once
// (across mailboxes/prekeyBundles/onetimePrekeyPools/signPublicKeys together).
// Since a mailboxId is just a random-looking 64-hex string anyone can mint for free,
// nothing else here stops an attacker from generating an unbounded number of them - this
// cap plus LRU eviction (see touchMailbox/evictMailboxData below) is what actually bounds
// memory. Evicting a real user's data only happens if MAX_TRACKED_MAILBOXES *other*
// distinct ids have been touched more recently than theirs - i.e. only under sustained
// large-scale abuse, not in normal operation.
const MAX_TRACKED_MAILBOXES = 20000;

// Independent of mailbox *count*, also cap the total bytes held across all mailbox
// message queues combined - this is what actually matters for worst-case RAM, since the
// per-mailbox cap (MAX_ITEMS_PER_MAILBOX * MAX_ENVELOPE_BYTES ≈ 64MB) times
// MAX_TRACKED_MAILBOXES would otherwise still allow attackers to rent well over a
// terabyte of memory by filling every tracked mailbox to the brim. Once this is hit,
// new messages are rejected (503) rather than evicting old ones - a message a legitimate
// contact is waiting to pick up should never be silently dropped to make room.
const MAX_TOTAL_MAILBOX_BYTES = 512 * 1024 * 1024; // 512 MB
let totalMailboxBytes = 0;

const rooms = new Map(); // code -> { peers: WebSocket[], createdAt: number }
const mailboxes = new Map(); // mailboxId -> [{ data: Buffer, ts: number }, ...]
const listeners = new Map(); // mailboxId -> WebSocket (the one device currently watching that mailbox live)
const prekeyBundles = new Map(); // mailboxId -> Buffer (JSON, opaque to this server)
const onetimePrekeyPools = new Map(); // mailboxId -> [{ id, key }, ...] (both just opaque strings to us)
const signPublicKeys = new Map(); // mailboxId -> raw Ed25519 public key (Buffer), sourced ONLY from that mailbox's own prekey publish
const usedAuthNonces = new Map(); // mailboxId -> Map(nonce -> expiresAt) - replay protection for every checkMailboxAuth-gated action (mailbox pulls, FCM register/unregister, listen-token registration, R2 upload presign)
// mailboxId -> opaque bearer token (string) this device registered (while unlocked, under a
// signed checkMailboxAuth proof) so its always-on background service can open the live
// `?listen=` WebSocket socket later WITHOUT the vault being unlocked and without the
// identity's private signing key being available - see the `/listen-token/:id` handler and
// the WS `listen` handler below for why a lower-value bearer token is used here instead of
// a per-connection Ed25519 signature (which the locked background service simply cannot
// produce). Rotating/re-registering a token invalidates whatever token was registered
// before it for that mailboxId.
const listenTokens = new Map();
const presignAttempts = new Map(); // mailboxId -> { count, windowStart } - throttle state for /r2/presign-upload
const mailboxPostAttempts = new Map(); // mailboxId -> { count, windowStart } - throttle state for POST /mailbox/:id deliveries
const globalRequestCounts = new Map(); // ip -> { count, windowStart } - throttle state for the global per-IP HTTP limit
const wsConnectCounts = new Map(); // ip -> { count, windowStart } - throttle state for the global per-IP WebSocket-connect limit

// LRU tracker for mailboxId -> "last touched" recency, used only to decide which
// mailbox's data to evict once MAX_TRACKED_MAILBOXES is exceeded (see touchMailbox /
// evictMailboxData below). A plain Map already preserves insertion order, so re-inserting
// a key on every touch is enough to keep it "most recently used" without extra bookkeeping.
const mailboxLru = new Map(); // mailboxId -> last-touched timestamp (value only used for debugging/logging)

/** Call whenever a mailboxId gains or refreshes an entry in ANY of the per-mailbox maps
 *  above (mailboxes, prekeyBundles, onetimePrekeyPools, signPublicKeys). Moves
 *  it to the "most recently used" end of mailboxLru, and if this is a *new* id that pushes
 *  the tracked count past MAX_TRACKED_MAILBOXES, evicts the least-recently-used one first. */
function touchMailbox(mailboxId) {
  const isNew = !mailboxLru.has(mailboxId);
  if (!isNew) mailboxLru.delete(mailboxId); // delete+re-set moves it to the end (most recent)
  mailboxLru.set(mailboxId, Date.now());
  if (isNew && mailboxLru.size > MAX_TRACKED_MAILBOXES) {
    const oldestId = mailboxLru.keys().next().value; // Map iteration order = insertion order
    if (oldestId !== undefined && oldestId !== mailboxId) {
      evictMailboxData(oldestId);
    }
  }
}

/** Removes every trace of a mailboxId from all per-mailbox state, including its LRU
 *  tracking entry. Used both for LRU eviction under memory pressure and would be the
 *  right place to hook in an explicit "delete my account" feature later. */
function evictMailboxData(mailboxId) {
  const queue = mailboxes.get(mailboxId);
  if (queue) {
    totalMailboxBytes -= queue.reduce((sum, item) => sum + item.data.length, 0);
  }
  mailboxes.delete(mailboxId);
  prekeyBundles.delete(mailboxId);
  onetimePrekeyPools.delete(mailboxId);
  signPublicKeys.delete(mailboxId);
  usedAuthNonces.delete(mailboxId);
  listenTokens.delete(mailboxId);
  presignAttempts.delete(mailboxId);
  mailboxPostAttempts.delete(mailboxId);
  mailboxLru.delete(mailboxId);
  const listener = listeners.get(mailboxId);
  if (listener) {
    listener.close(1001, 'mailbox evicted'); // frees the socket; app will just reconnect/republish
    listeners.delete(mailboxId);
  }
}

/** Everything on this server that rate-limits by IP (global request/connect limits,
 *  /redeem, /admin/codes*) needs the caller's REAL address, not the TCP socket's peer
 *  address - on a platform like Render, every request arrives at this process from
 *  Render's own edge proxy, so `req.socket.remoteAddress` is always that proxy's internal
 *  address, identical for every single visitor. Left as-is, every IP-keyed limiter above
 *  would silently lump every real visitor into one shared bucket, so one person's ordinary
 *  traffic can trip a limit meant for a single abusive caller, while an actual attacker
 *  rotating real IPs sails through untouched.
 *  `X-Forwarded-For` is how that proxy hands the original client address on: it's a
 *  comma-separated list built left-to-right as each hop appends the address it received
 *  from, so the FIRST entry is what the closest-to-the-client hop saw. Render sits as the
 *  only proxy in front of this process, so that first entry is the real client - trusting
 *  it here is safe specifically because nothing untrusted sits between Render and this
 *  server. (If this is ever deployed directly reachable, without a trusted proxy in front,
 *  a client could forge this header to pick its own rate-limit bucket - set TRUST_PROXY=
 *  false in that case to fall back to the raw socket address instead.)
 */
const TRUST_PROXY = process.env.TRUST_PROXY !== 'false'; // Render (and most PaaS hosts) sit in front as a trusted proxy by default
function getClientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.length > 0) {
      const first = forwarded.split(',')[0].trim();
      if (first) return first;
    }
  }
  return req.socket.remoteAddress || 'unknown';
}

/** Generic sliding-window per-IP throttle, shared shape with isRedeemRateLimited but
 *  parameterized so it can back both the global HTTP limiter and the WS-connect limiter
 *  with their own independent limits/windows/state maps. */
function isRateLimited(store, ip, limit, windowMs) {
  const now = Date.now();
  const entry = store.get(ip);
  if (!entry || now - entry.windowStart > windowMs) {
    store.set(ip, { count: 1, windowStart: now });
    return false;
  }
  entry.count++;
  return entry.count > limit;
}

// ---------------------------------------------------------------------------
// (pre37) Güven puanları: ALICI İMZALI oylar. Röle oy ÜRETEMEZ (imzayı alıcının anahtarı atar) ve oyu
// kabul etmeden önce iki imzayı da doğrular: (1) alıcının oy imzası, (2) satıcının KEYRELEASE makbuz imzası
// ("bu takasta satıcı içerik anahtarını gerçekten gönderdi"). Böylece takas yapmamış biri satıcıyı karalayamaz ve
// çöp oylar satıcının kotasını dolduramaz. İstemciler yine de her oyu kendileri doğrular (röleye körü körüne güvenmez).
// Veri STATE_FILE ile kalıcıdır; ücretsiz Render'da kaybolursa alıcıların uygulamaları kendi oylarını yeniden yükler.
// ---------------------------------------------------------------------------
const ratings = new Map(); // satıcı kimliği (hex) -> Map(offerId -> oy)
let totalRatings = 0;
const ratingPostLimiter = new Map();
const MAX_RATING_BYTES = 12 * 1024;
const MAX_RATINGS_PER_SELLER = 500;
const MAX_RATINGS_TOTAL = 50000;
const RATING_POSTS_PER_HOUR_PER_IP = 60;
const RATING_MODES = new Set(['BTC_COLL', 'BTC', 'XMR']);
const HEX_PUBKEY_RE = /^0[23][a-f0-9]{64}$/;
const HEX_SIG_RE = /^[a-f0-9]{8,200}$/;
const SPKI_SECP256K1_COMPRESSED_PREFIX = Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex');

function secp256k1KeyFromCompressedHex(hex) {
  if (typeof hex !== 'string' || !HEX_PUBKEY_RE.test(hex)) return null;
  try {
    return crypto.createPublicKey({ key: Buffer.concat([SPKI_SECP256K1_COMPRESSED_PREFIX, Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' });
  } catch (e) { return null; }
}

/** Uygulamadaki ECDSA.signData ile aynı: imza = DER ECDSA(secp256k1) üzerinde SHA-256(UTF-8 veri). */
function verifyEcdsaSecp256k1(dataStr, sigHex, pubHex) {
  const key = secp256k1KeyFromCompressedHex(pubHex);
  if (!key || typeof sigHex !== 'string' || !HEX_SIG_RE.test(sigHex)) return false;
  try { return crypto.verify('sha256', Buffer.from(dataStr, 'utf8'), key, Buffer.from(sigHex, 'hex')); } catch (e) { return false; }
}

/** Uygulamadaki TradeMessageCanonicalizer.canon ile aynı: her alan "<UTF-8 bayt uzunluğu>:<değer>". */
function ratingCanon(...fields) {
  return fields.map((f) => { const str = String(f); return Buffer.byteLength(str, 'utf8') + ':' + str; }).join('');
}

function validateRating(o) {
  if (!o || typeof o !== 'object') return null;
  const { offerId, seller, buyer, vote, mode, ts, amt, ek, ekSig, sig } = o;
  if (typeof offerId !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(offerId)) return null;
  if (typeof seller !== 'string' || !HEX_PUBKEY_RE.test(seller)) return null;
  if (typeof buyer !== 'string' || !HEX_PUBKEY_RE.test(buyer) || buyer === seller) return null;
  if (vote !== 'OK' && vote !== 'BAD') return null;
  if (typeof mode !== 'string' || !RATING_MODES.has(mode)) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isInteger(ts) || ts < nowSec - 5 * 365 * 86400 || ts > nowSec + 86400) return null;
  if (!Number.isSafeInteger(amt) || amt < 0) return null; // (pre39) takas tutarı (sat / piconero), alıcı imzasının içinde
  if (typeof ek !== 'string' || ek.length < 1 || ek.length > 8192) return null;
  if (typeof ekSig !== 'string' || !HEX_SIG_RE.test(ekSig)) return null;
  if (typeof sig !== 'string' || !HEX_SIG_RE.test(sig)) return null;
  const ekHash = crypto.createHash('sha256').update(ek, 'utf8').digest('hex');
  if (!verifyEcdsaSecp256k1(ratingCanon('RATING2', offerId, seller, buyer, vote, mode, ts, amt, ekHash), sig, buyer)) return null;
  if (!verifyEcdsaSecp256k1(ratingCanon('KEYRELEASE', offerId, ek), ekSig, seller)) return null;
  return { offerId, seller, buyer, vote, mode, ts, amt, ek, ekSig, sig };
}

// --- S3-compatible large file storage (Backblaze B2, Cloudflare R2, or any other
//     S3-compatible provider - just point S3_ENDPOINT at whichever one you use). ---
const S3_ENDPOINT = process.env.S3_ENDPOINT; // e.g. https://s3.us-west-004.backblazeb2.com
const S3_ACCESS_KEY_ID = process.env.S3_ACCESS_KEY_ID;
const S3_SECRET_ACCESS_KEY = process.env.S3_SECRET_ACCESS_KEY;
const S3_BUCKET_NAME = process.env.S3_BUCKET_NAME;
const S3_REGION = process.env.S3_REGION || 'us-east-1'; // Backblaze needs the real region (e.g. us-west-004); harmless default for providers that ignore it
const R2_ENABLED = Boolean(S3Client && getSignedUrl && S3_ENDPOINT && S3_ACCESS_KEY_ID && S3_SECRET_ACCESS_KEY && S3_BUCKET_NAME);
const R2_BUCKET_NAME = S3_BUCKET_NAME; // kept as an alias so the rest of the file below doesn't need touching

const s3 = R2_ENABLED
  ? new S3Client({
      region: S3_REGION,
      endpoint: S3_ENDPOINT,
      forcePathStyle: true, // Backblaze B2 (and several other non-R2 providers) require path-style requests
      credentials: { accessKeyId: S3_ACCESS_KEY_ID, secretAccessKey: S3_SECRET_ACCESS_KEY },
    })
  : null;


// ---------------------------------------------------------------------------------------
// YEREL DOSYA DEPOSU (Backblaze/S3 YOKSA devreye girer)
// Uygulama dosyaları hep aynı akışla gönderir: presign-upload -> PUT -> presign-download -> GET.
// S3 ayarlanmamışsa bu röle aynı uçları kendisi sunar: yükleme/indirme adresleri bu röleyi
// gösterir, dosya (zaten uçtan uca şifreli) röle makinesinin diskine yazılır ve süresi dolunca silinir.
// Uygulamada hiçbir değişiklik gerekmez.
// Ortam: FILES_DIR (varsayılan ./relay-files), PUBLIC_URL (dışarıdan görünen adres; verilmezse
// istekteki Host/X-Forwarded-Proto kullanılır), FILES_TTL_HOURS (varsayılan 72), FILES_MAX_TOTAL_MB (varsayılan 2048).
// ---------------------------------------------------------------------------------------
const LOCAL_FILES_ENABLED = !R2_ENABLED;
const _fsF = require('fs');
const _pathF = require('path');
const FILES_DIR = process.env.FILES_DIR || _pathF.join(__dirname, 'relay-files');
const FILES_TTL_MS = (Number(process.env.FILES_TTL_HOURS) || 72) * 3600 * 1000;
const FILES_MAX_TOTAL_BYTES = (Number(process.env.FILES_MAX_TOTAL_MB) || 2048) * 1024 * 1024;
const FILE_KEY_RE = /^[a-f0-9]{48}$/;
let localSecret = null;
let localTotalBytes = 0;
const reservedUploads = new Map(); // key -> bytes ayrılan (tamamlanmamış yüklemeler)

if (LOCAL_FILES_ENABLED) {
  try {
    _fsF.mkdirSync(FILES_DIR, { recursive: true, mode: 0o700 });
    const sp = _pathF.join(FILES_DIR, '.secret');
    if (_fsF.existsSync(sp)) localSecret = _fsF.readFileSync(sp, 'utf8').trim();
    if (!localSecret || localSecret.length < 32) {
      localSecret = crypto.randomBytes(32).toString('hex');
      _fsF.writeFileSync(sp, localSecret, { mode: 0o600 });
    }
    for (const f of _fsF.readdirSync(FILES_DIR)) {
      if (FILE_KEY_RE.test(f)) localTotalBytes += _fsF.statSync(_pathF.join(FILES_DIR, f)).size;
      else if (f.endsWith('.part')) { try { _fsF.unlinkSync(_pathF.join(FILES_DIR, f)); } catch (e) {} }
    }
    console.log(`[dosya] yerel dosya deposu açık: ${FILES_DIR} (S3 ayarlı değil)`);
    if (process.env.RENDER && !process.env.FILES_DIR) {
      console.log('[dosya] UYARI: Render ücretsiz diski geçicidir; dosyalar yeniden başlatmada silinir. Kalıcı çözüm için Backblaze B2 kullan.');
    }
  } catch (e) {
    console.log('[dosya] yerel depo açılamadı:', e.message);
  }
  setInterval(() => {
    try {
      const now = Date.now();
      for (const f of _fsF.readdirSync(FILES_DIR)) {
        if (!FILE_KEY_RE.test(f)) continue;
        const p = _pathF.join(FILES_DIR, f);
        const st = _fsF.statSync(p);
        if (now - st.mtimeMs > FILES_TTL_MS) { _fsF.unlinkSync(p); localTotalBytes = Math.max(0, localTotalBytes - st.size); }
      }
    } catch (e) {}
  }, 30 * 60 * 1000).unref();
}

function localBase(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/+$/, '');
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return `${proto}://${req.headers.host}`;
}
function localSig(method, key, exp, len) {
  return crypto.createHmac('sha256', localSecret).update(`${method}|${key}|${exp}|${len}`).digest('hex');
}
function localSigOk(method, key, exp, len, sig) {
  if (!sig || !/^[a-f0-9]{64}$/.test(sig)) return false;
  if (!(Number(exp) > Date.now())) return false;
  const want = Buffer.from(localSig(method, key, exp, len), 'hex');
  const got = Buffer.from(sig, 'hex');
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}
function localSignedUrl(req, method, key, ttlSec, len) {
  const exp = Date.now() + ttlSec * 1000;
  return `${localBase(req)}/files/${key}?exp=${exp}&len=${len}&sig=${localSig(method, key, exp, len)}`;
}

const PRESIGN_UPLOAD_EXPIRY_SECONDS = 6 * 60 * 60; // generous window for slow uploads
const PRESIGN_DOWNLOAD_EXPIRY_SECONDS = 60 * 60;

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** Wraps a raw 32-byte Ed25519 public key in the minimal DER SubjectPublicKeyInfo
 *  structure Node's crypto module needs in order to build a usable public KeyObject
 *  out of it. Returns null if `raw` isn't exactly 32 bytes. */
function ed25519RawToKeyObject(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== ED25519_RAW_PUBKEY_BYTES) return null;
  try {
    const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
    return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch (e) {
    return null;
  }
}

/** Verifies an Ed25519 signature over `message` against the raw public key this server
 *  has on file for `mailboxId` - never against any key supplied in the request being
 *  verified. Returns false on any malformed input rather than throwing, so callers can
 *  treat "false" as simply "not authenticated". */
function verifyEd25519(mailboxId, message, sigBuffer) {
  const rawKey = signPublicKeys.get(mailboxId);
  if (!rawKey) return false; // this mailbox has never published a signing key - nothing to verify against
  if (!Buffer.isBuffer(sigBuffer) || sigBuffer.length !== ED25519_SIG_BYTES) return false;
  const keyObject = ed25519RawToKeyObject(rawKey);
  if (!keyObject) return false;
  try {
    // crypto.verify with a null algorithm is how Node signals "use the algorithm implied
    // by the key type" for Ed25519/Ed448 (EdDSA signs the message directly, no separate
    // digest step) - this is the documented API, not a hack.
    return crypto.verify(null, message, keyObject, sigBuffer);
  } catch (e) {
    return false;
  }
}

/** Checks (and records) a `nonce` for a signed owner-proof request. Returns true if this
 *  exact nonce has already been used for this mailbox within the retention window (i.e.
 *  this is a replay and must be rejected); otherwise records it as used and returns false.
 *  Shared across every purpose (mailbox pulls, FCM register/unregister, listen-token
 *  registration, R2 upload presign) - safe to share because the signed message itself (see
 *  checkMailboxAuth below) is prefixed with the purpose string, so a nonce collision across
 *  two different purposes would require the same random 16+ bytes to be drawn twice, which
 *  is already the birthday-bound replay risk any nonce scheme accepts. */
function isAuthNonceReplayed(mailboxId, nonce) {
  const now = Date.now();
  if (!usedAuthNonces.has(mailboxId)) usedAuthNonces.set(mailboxId, new Map());
  const seen = usedAuthNonces.get(mailboxId);
  const existing = seen.get(nonce);
  if (existing && existing > now) return true; // still within its retention window - replay
  seen.set(nonce, now + PULL_NONCE_RETENTION_MS);
  return false;
}

/** Full check for any request that must prove ownership of `mailboxId` via the identity's
 *  Ed25519 signing key - GET /mailbox/:id (job 6), POST/DELETE /fcm-token/:id (job 4),
 *  POST /listen-token/:id, and POST /r2/presign-upload/:id (job 7 and jobs 4/5 respectively
 *  in the header comment). `ts` and `nonce` are the raw query-param strings; `sigBase64` is
 *  the raw `sig` query param. `purpose` is a short fixed string identifying which action is
 *  being authorized (e.g. 'mailbox-pull', 'fcm-register') and is baked into the signed
 *  message itself - this is what stops a signature captured for one action (say, a mailbox
 *  pull) from being replayed against a *different* action (say, silently re-registering an
 *  attacker's own FCM token or upload-presign request) even though both share the exact
 *  same mailboxId/ts/nonce shape. Returns { ok: true } or { ok: false, status, message }
 *  describing exactly why it was rejected, so each HTTP handler can respond precisely
 *  without duplicating this logic. */
function checkMailboxAuth(mailboxId, tsRaw, nonce, sigBase64, purpose) {
  if (!signPublicKeys.has(mailboxId)) {
    // No signing key on file yet for this mailbox - it has never published a prekey
    // bundle, so there is no identity to verify this proof against. The app is expected to
    // publish its prekey bundle (which now always includes signPublicKey) before it ever
    // needs to prove ownership of its own mailbox.
    return { ok: false, status: 401, message: 'no signing key on file for this mailbox - publish a prekey bundle first' };
  }
  if (typeof nonce !== 'string' || !PULL_NONCE_RE.test(nonce)) {
    return { ok: false, status: 400, message: 'missing or malformed nonce' };
  }
  if (typeof sigBase64 !== 'string' || !PULL_SIG_RE.test(sigBase64)) {
    return { ok: false, status: 400, message: 'missing or malformed sig' };
  }
  const ts = Number(tsRaw);
  if (!Number.isFinite(ts)) {
    return { ok: false, status: 400, message: 'missing or malformed ts' };
  }
  // The three checks below (stale timestamp, replayed nonce, bad signature) are
  // deliberately collapsed into one identical status+message. Telling a caller WHICH of
  // the three failed is a small oracle: a captured-but-expired proof, a replayed nonce,
  // and a proof signed with the wrong key would otherwise each produce a distinguishable
  // response, letting an attacker probing this endpoint learn more than "that attempt
  // didn't work". The cryptographic strength here already makes this hard to exploit in
  // practice, but there's no reason to hand over the extra bit of information for free.
  const AUTH_FAILED = { ok: false, status: 401, message: 'authentication failed' };
  if (Math.abs(Date.now() - ts) > PULL_AUTH_WINDOW_MS) {
    return AUTH_FAILED;
  }
  if (isAuthNonceReplayed(mailboxId, nonce)) {
    return AUTH_FAILED;
  }
  let sigBuffer;
  try {
    // Buffer.from(str, 'base64') already accepts both the standard (+/) and URL-safe
    // (-_) alphabets transparently - no normalization needed before decoding.
    sigBuffer = Buffer.from(sigBase64, 'base64');
  } catch (e) {
    return { ok: false, status: 400, message: 'malformed sig' };
  }
  const message = Buffer.from(`${purpose}|${mailboxId}|${tsRaw}|${nonce}`, 'utf8');
  if (!verifyEd25519(mailboxId, message, sigBuffer)) {
    return AUTH_FAILED;
  }
  return { ok: true };
}

const server = http.createServer(async (req, res) => {
  // Global abuse guard (job 9): every request, on every endpoint, counts against a
  // per-IP budget - previously only /redeem had any throttling at all, so every other
  // endpoint (mailbox POST/GET, prekey publish, one-time prekey upload, FCM token
  // registration, R2 presign...) could be hammered without limit from a single source.
  const clientIp = getClientIp(req);
  if (isRateLimited(globalRequestCounts, clientIp, GLOBAL_RATE_LIMIT, GLOBAL_RATE_WINDOW_MS)) {
    res.writeHead(429, { 'Content-Type': 'text/plain' }).end('too many requests, slow down');
    return;
  }

  const url = new URL(req.url, 'http://relay');
  // (pre34) Hafif sağlık/keep-alive yolu: uygulamadaki "Röleyi uyanık tut" düğmesi ve harici ping servisleri buraya istek atar.
  if (url.pathname === '/health' && (req.method === 'GET' || req.method === 'HEAD')) {
    res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
    return;
  }
  const mailboxMatch = url.pathname.match(/^\/mailbox\/([a-f0-9]{64})$/);

  if (mailboxMatch && req.method === 'POST') {
    const mailboxId = mailboxMatch[1];
    if (isRateLimited(mailboxPostAttempts, mailboxId, MAILBOX_POST_RATE_LIMIT, MAILBOX_POST_RATE_WINDOW_MS)) {
      res.writeHead(429).end('too many messages to this mailbox, slow down');
      return;
    }
    try {
      const body = await readBody(req, MAX_ENVELOPE_BYTES);
      if (body.length === 0) {
        res.writeHead(400).end('empty body');
        return;
      }
      if (!mailboxes.has(mailboxId)) mailboxes.set(mailboxId, []);
      const queue = mailboxes.get(mailboxId);
      if (queue.length >= MAX_ITEMS_PER_MAILBOX) {
        res.writeHead(429).end('mailbox full');
        return;
      }
      if (totalMailboxBytes + body.length > MAX_TOTAL_MAILBOX_BYTES) {
        // Server-wide storage is full. Reject rather than evict - an undelivered message
        // a real contact is waiting on should never be silently dropped to make room for
        // someone else's. This should only ever trigger under sustained abuse; a legit
        // deployment's steady-state usage sits far below this cap.
        res.writeHead(503).end('relay storage full, try again later');
        return;
      }
      touchMailbox(mailboxId);
      queue.push({ data: body, ts: Date.now() });
      totalMailboxBytes += body.length;
      res.writeHead(200).end('ok');

      // If the owner currently has this mailbox open live, nudge them immediately
      // instead of making them wait for their next scheduled poll.
      const listener = listeners.get(mailboxId);
      if (listener && listener.readyState === WebSocket.OPEN) {
        listener.send('new-message');
      }
    } catch (e) {
      res.writeHead(413).end('payload too large');
    }
    return;
  }

  if (mailboxMatch && req.method === 'GET') {
    const mailboxId = mailboxMatch[1];
    const auth = checkMailboxAuth(
      mailboxId,
      url.searchParams.get('ts'),
      url.searchParams.get('nonce'),
      url.searchParams.get('sig'),
      'mailbox-pull'
    );
    if (!auth.ok) {
      res.writeHead(auth.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: auth.message }));
      return;
    }
    const queue = mailboxes.get(mailboxId) || [];
    mailboxes.delete(mailboxId); // fetch-and-clear: picked up messages are removed immediately
    totalMailboxBytes -= queue.reduce((sum, item) => sum + item.data.length, 0);
    const items = queue.map((item) => item.data.toString('base64'));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ items }));
    return;
  }

  // --- R2 large file storage endpoints ---
  //
  // Upload presigning now requires the same signed owner-proof as a mailbox pull, keyed by
  // the SENDER's own mailboxId (path param, not a query string, so it reads the same as the
  // other per-mailbox endpoints). Previously this was fully anonymous and unlimited - no
  // identity check, no size cap, no rate limit - which meant literally anyone could mint
  // presigned upload URLs into this bucket at will, turning it into an open anonymous file
  // drop (storage/cost DoS, and a real legal exposure if it gets used to host arbitrary
  // content). Two more things had to change alongside the auth check to actually close that
  // off: (1) the caller now declares the exact byte size it intends to upload, which is
  // baked into the signed PutObjectCommand as ContentLength - S3 rejects the eventual PUT if
  // its real Content-Length doesn't match exactly, so this is a hard cap, not an honor
  // system; and (2) a per-mailbox request-rate limit, independent of the global per-IP one,
  // since an authenticated-but-malicious/compromised device could otherwise still mint an
  // unbounded number of max-size presigned URLs one at a time.

  // --- Yerel dosya deposu uçları (yalnızca S3 yoksa) ---
  const filesMatch = url.pathname.match(/^\/files\/([a-f0-9]{48})$/);
  if (filesMatch && LOCAL_FILES_ENABLED && (req.method === 'PUT' || req.method === 'GET')) {
    const key = filesMatch[1];
    const exp = url.searchParams.get('exp');
    const len = url.searchParams.get('len') || '0';
    const sig = url.searchParams.get('sig');
    const fpath = _pathF.join(FILES_DIR, key);
    if (req.method === 'GET') {
      if (!localSigOk('GET', key, exp, '0', sig) && !localSigOk('GET', key, exp, len, sig)) { res.writeHead(403).end('bad signature'); return; }
      let st;
      try { st = _fsF.statSync(fpath); } catch (e) { res.writeHead(404).end('not found'); return; }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': st.size, 'Cache-Control': 'no-store' });
      _fsF.createReadStream(fpath).pipe(res);
      return;
    }
    // PUT
    if (!localSigOk('PUT', key, exp, len, sig)) { res.writeHead(403).end('bad signature'); return; }
    const declared = Number(len);
    const cl = Number(req.headers['content-length']);
    if (!Number.isInteger(declared) || declared <= 0 || declared > MAX_UPLOAD_BYTES || cl !== declared) {
      res.writeHead(400).end('content-length mismatch'); return;
    }
    if (_fsF.existsSync(fpath) || reservedUploads.has(key)) { res.writeHead(409).end('exists'); return; }
    if (localTotalBytes + declared > FILES_MAX_TOTAL_BYTES) { res.writeHead(507).end('relay file storage full'); return; }
    reservedUploads.set(key, declared);
    localTotalBytes += declared;
    const tmp = fpath + '.part';
    const out = _fsF.createWriteStream(tmp, { mode: 0o600 });
    let got = 0, failed = false;
    const fail = (code, msg) => {
      if (failed) return; failed = true;
      reservedUploads.delete(key); localTotalBytes = Math.max(0, localTotalBytes - declared);
      try { out.destroy(); _fsF.unlinkSync(tmp); } catch (e) {}
      if (!res.headersSent) res.writeHead(code).end(msg);
    };
    req.on('data', (c) => { got += c.length; if (got > declared) { fail(400, 'too large'); req.destroy(); } });
    req.on('aborted', () => fail(400, 'aborted'));
    req.on('error', () => fail(400, 'error'));
    out.on('error', () => fail(500, 'disk error'));
    out.on('finish', () => {
      if (failed) return;
      if (got !== declared) { fail(400, 'size mismatch'); return; }
      try { _fsF.renameSync(tmp, fpath); } catch (e) { fail(500, 'disk error'); return; }
      reservedUploads.delete(key);
      res.writeHead(200).end('ok');
    });
    req.pipe(out);
    return;
  }

  const presignUploadMatch = url.pathname.match(/^\/r2\/presign-upload\/([a-f0-9]{64})$/);

  if (presignUploadMatch && req.method === 'POST') {
    if (!R2_ENABLED && !(LOCAL_FILES_ENABLED && localSecret)) {
      res.writeHead(503).end('file storage unavailable');
      return;
    }
    const mailboxId = presignUploadMatch[1];
    const auth = checkMailboxAuth(
      mailboxId,
      url.searchParams.get('ts'),
      url.searchParams.get('nonce'),
      url.searchParams.get('sig'),
      'r2-presign-upload'
    );
    if (!auth.ok) {
      res.writeHead(auth.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: auth.message }));
      return;
    }
    if (isRateLimited(presignAttempts, mailboxId, PRESIGN_RATE_LIMIT, PRESIGN_RATE_WINDOW_MS)) {
      res.writeHead(429).end('too many upload requests for this mailbox, slow down');
      return;
    }
    try {
      const body = await readBody(req, MAX_PRESIGN_REQUEST_BYTES);
      const parsed = JSON.parse(body.toString('utf8'));
      const contentLength = Number(parsed.contentLength);
      if (!Number.isFinite(contentLength) || contentLength <= 0 || !Number.isInteger(contentLength)) {
        res.writeHead(400).end('expected {"contentLength": <positive integer bytes>}');
        return;
      }
      if (contentLength > MAX_UPLOAD_BYTES) {
        res.writeHead(413).end(`contentLength exceeds the ${MAX_UPLOAD_BYTES} byte limit`);
        return;
      }
      const key = crypto.randomBytes(24).toString('hex');
      if (!R2_ENABLED) {
        const uploadUrl = localSignedUrl(req, 'PUT', key, PRESIGN_UPLOAD_EXPIRY_SECONDS, contentLength);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ key, uploadUrl }));
        return;
      }
      const uploadUrl = await getSignedUrl(
        s3,
        new PutObjectCommand({
          Bucket: R2_BUCKET_NAME,
          Key: key,
          ContentLength: contentLength,
          ContentType: 'application/octet-stream',
        }),
        { expiresIn: PRESIGN_UPLOAD_EXPIRY_SECONDS }
      );
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ key, uploadUrl }));
    } catch (e) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  // 🔒 GÜVENLİK DÜZELTMESİ - key artık query string'te DEĞİL, POST body'sinde geliyor.
  // Query string'deki bir capability key, bu sunucunun kendi console.log'larına hiç
  // düşmese de, Render gibi barındırma platformlarının/önündeki proxy'lerin varsayılan
  // erişim loglarına (genelde metod+path+query yazar, body/header yazmaz) sızabilirdi.
  // Bearer-capability modelinin kendisi değişmedi (bilinçli tasarım, sunucunun hiçbir şey
  // bilmemesi hedefiyle uyumlu) - sadece key'in görünür olduğu yer değişti.
  if (url.pathname === '/r2/presign-download' && req.method === 'POST') {
    if (!R2_ENABLED && !(LOCAL_FILES_ENABLED && localSecret)) {
      res.writeHead(503).end('file storage unavailable');
      return;
    }
    try {
      const body = await readBody(req, MAX_PRESIGN_REQUEST_BYTES);
      const parsed = JSON.parse(body.toString('utf8'));
      const key = parsed.key;
      if (!key || !/^[a-f0-9]{48}$/.test(key)) {
        res.writeHead(400).end('invalid key');
        return;
      }
      if (!R2_ENABLED) {
        if (!_fsF.existsSync(_pathF.join(FILES_DIR, key))) { res.writeHead(404).end('not found'); return; }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ downloadUrl: localSignedUrl(req, 'GET', key, PRESIGN_DOWNLOAD_EXPIRY_SECONDS, '0') }));
        return;
      }
      const downloadUrl = await getSignedUrl(
        s3,
        new GetObjectCommand({ Bucket: R2_BUCKET_NAME, Key: key }),
        { expiresIn: PRESIGN_DOWNLOAD_EXPIRY_SECONDS }
      );
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ downloadUrl }));
    } catch (e) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  if (url.pathname === '/r2/object' && req.method === 'POST') {
    if (!R2_ENABLED && !(LOCAL_FILES_ENABLED && localSecret)) {
      res.writeHead(503).end('file storage unavailable');
      return;
    }
    try {
      const body = await readBody(req, MAX_PRESIGN_REQUEST_BYTES);
      const parsed = JSON.parse(body.toString('utf8'));
      const key = parsed.key;
      if (!key || !/^[a-f0-9]{48}$/.test(key)) {
        res.writeHead(400).end('invalid key');
        return;
      }
      if (!R2_ENABLED) {
        try { const p = _pathF.join(FILES_DIR, key); const st = _fsF.statSync(p); _fsF.unlinkSync(p); localTotalBytes = Math.max(0, localTotalBytes - st.size); } catch (e) {}
        res.writeHead(200).end('ok');
        return;
      }
      await s3.send(new DeleteObjectCommand({ Bucket: R2_BUCKET_NAME, Key: key }));
      res.writeHead(200).end('ok');
    } catch (e) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  // --- (pre37) Güven puanı uçları ---
  if (url.pathname === '/ratings' && req.method === 'POST') {
    if (isRateLimited(ratingPostLimiter, getClientIp(req), RATING_POSTS_PER_HOUR_PER_IP, 60 * 60 * 1000)) {
      res.writeHead(429).end('rate limited');
      return;
    }
    try {
      const body = await readBody(req, MAX_RATING_BYTES);
      let parsed;
      try { parsed = JSON.parse(body.toString('utf8')); } catch (e) { res.writeHead(400).end('body must be valid JSON'); return; }
      const r = validateRating(parsed);
      if (!r) { res.writeHead(400).end('invalid rating'); return; }
      let perSeller = ratings.get(r.seller);
      if (perSeller && perSeller.has(r.offerId)) {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true,"dup":true}');
        return;
      }
      if (totalRatings >= MAX_RATINGS_TOTAL || (perSeller && perSeller.size >= MAX_RATINGS_PER_SELLER)) {
        res.writeHead(507).end('rating storage full');
        return;
      }
      if (!perSeller) { perSeller = new Map(); ratings.set(r.seller, perSeller); }
      perSeller.set(r.offerId, r);
      totalRatings++;
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
    } catch (err) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  const ratingsMatch = url.pathname.match(/^\/ratings\/(0[23][a-f0-9]{64})$/);
  if (ratingsMatch && req.method === 'GET') {
    const per = ratings.get(ratingsMatch[1]);
    const list = per ? Array.from(per.values()) : [];
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ ratings: list }));
    return;
  }

  // --- Prekey bundle endpoints (for Double Ratchet session setup) ---
  const prekeyMatch = url.pathname.match(/^\/prekeys\/([a-f0-9]{64})$/);

  if (prekeyMatch && req.method === 'POST') {
    const mailboxId = prekeyMatch[1];
    try {
      const body = await readBody(req, MAX_PREKEY_BUNDLE_BYTES);
      if (body.length === 0) {
        res.writeHead(400).end('empty body');
        return;
      }

      // Validate the body is well-formed JSON *before* storing anything. Previously a
      // non-JSON body was silently accepted and stored as-is (with the parse failure
      // below just swallowed), which meant the *next* GET for this id would crash trying
      // to JSON.parse it - see the try/catch there for the defense-in-depth side of this,
      // but the actual fix is to never let garbage into prekeyBundles in the first place.
      let parsed;
      try {
        parsed = JSON.parse(body.toString('utf8'));
      } catch (e) {
        res.writeHead(400).end('body must be valid JSON');
        return;
      }

      // Proof-of-possession / anti-hijack (job 1 below): a mailboxId is just a hash of a
      // public key anyone can see (shared via QR code, contact adding, etc.), and this
      // endpoint has no way to verify the caller actually holds the matching private key.
      // Without any further check, whoever POSTs *first* (or POSTs *last*, since this used
      // to unconditionally overwrite) effectively owns the identity attached to that id -
      // including an attacker overwriting an *already-established* victim's signPublicKey
      // to silently take over their mailbox (bypassing the signed-pull protection in job 6
      // entirely) and MITM anyone who starts a new X3DH session with them.
      //
      // We can't fully prevent a race to claim a *brand new* id (that would need a
      // challenge-response step tied to the DH private key, a larger protocol change), but
      // we CAN and do prevent an already-claimed id from ever being silently reassigned:
      // trust-on-first-publish, then pin. The first bundle ever published for a mailboxId
      // fixes its signPublicKey; every later publish (bundle refresh, SPK/PQ prekey
      // rotation, etc.) must carry that exact same signPublicKey or is rejected outright -
      // nothing about the mailbox's stored data changes on a rejected publish.
      const newSignKeyBase64 = typeof parsed.signPublicKey === 'string' ? parsed.signPublicKey : null;
      const newRawKey = newSignKeyBase64 ? Buffer.from(newSignKeyBase64, 'base64') : null;
      const newKeyValid = newRawKey && newRawKey.length === ED25519_RAW_PUBKEY_BYTES;

      const existingRawKey = signPublicKeys.get(mailboxId);
      if (existingRawKey) {
        // This id has a pinned identity already - the new publish must match it exactly.
        if (!newKeyValid || !existingRawKey.equals(newRawKey)) {
          res.writeHead(409).end('this mailbox id is already claimed by a different signPublicKey');
          return;
        }
      }
      // else: first publish ever for this id (TOFU) - accept and pin whatever key (if any)
      // it declares. An id published with no signPublicKey at all stays unpinned (older
      // app builds); signed-pull auth simply won't be available for it until a bundle that
      // does include one is published, at which point IT becomes pinned going forward.

      prekeyBundles.set(mailboxId, body); // simply overwrite - always just the latest bundle
      touchMailbox(mailboxId);
      if (newKeyValid) {
        signPublicKeys.set(mailboxId, newRawKey);
      }

      res.writeHead(200).end('ok');
    } catch (e) {
      res.writeHead(413).end('payload too large');
    }
    return;
  }

  if (prekeyMatch && req.method === 'GET') {
    const mailboxId = prekeyMatch[1];
    const bundle = prekeyBundles.get(mailboxId);
    if (!bundle) {
      res.writeHead(404).end('no prekey bundle published for this id');
      return;
    }
    // Hand out (and permanently remove) one one-time prekey if any are left - this is
    // what makes each of them single-use: once popped here, it can never be given to
    // anyone else, even if this exact request somehow ran twice.
    const pool = onetimePrekeyPools.get(mailboxId);
    let oneTime = null;
    if (pool && pool.length > 0) {
      oneTime = pool.shift();
    }

    // Defense-in-depth: the POST handler above now refuses to store anything that isn't
    // valid JSON, so this should never actually throw - but if it somehow does (e.g. data
    // written by a future code path that forgets that invariant), fail this one request
    // with a 500 instead of letting the exception escape as an unhandled rejection and
    // crash the entire process (see the global unhandledRejection/uncaughtException
    // handlers below for the same defense at the process level).
    let bundleJson;
    try {
      bundleJson = JSON.parse(bundle.toString('utf8'));
    } catch (e) {
      res.writeHead(500).end('stored bundle is corrupted');
      return;
    }
    if (oneTime) bundleJson.oneTimePrekey = oneTime;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(bundleJson));
    return;
  }

  // --- One-time prekey upload (a batch at once) ---
  //
  // Now requires the same signed owner-proof as every other mailbox-specific endpoint
  // (mailbox pull, FCM register/unregister, R2 upload presign). Previously this was the
  // one mailbox-scoped endpoint left wide open - mailboxId isn't secret (it's handed out
  // during pairing/QR), so anyone could POST their own "one-time prekeys" into a victim's
  // pool. Since the pool is FIFO (oldest entries handed out first via GET /prekeys/:id) an
  // attacker who got there first would have their planted keys served up before the real
  // device's own keys, which is both a DoS (crowding out genuine prekeys, on top of the
  // existing MAX_ONETIME_POOL_SIZE cap) and a forward-secrecy problem (a prekey the
  // attacker generated themselves means they already know the private half of one leg of
  // the recipient's X3DH handshake). Gating this behind checkMailboxAuth closes it the same
  // way the sibling endpoints were closed - only whoever holds the mailbox's signing key can
  // add to its own pool now.
  const onetimeMatch = url.pathname.match(/^\/prekeys\/([a-f0-9]{64})\/onetime$/);

  if (onetimeMatch && req.method === 'POST') {
    const mailboxId = onetimeMatch[1];
    const auth = checkMailboxAuth(
      mailboxId,
      url.searchParams.get('ts'),
      url.searchParams.get('nonce'),
      url.searchParams.get('sig'),
      'onetime-prekey-upload'
    );
    if (!auth.ok) {
      res.writeHead(auth.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: auth.message }));
      return;
    }
    try {
      const body = await readBody(req, MAX_ONETIME_UPLOAD_BYTES);
      const parsed = JSON.parse(body.toString('utf8'));
      if (!Array.isArray(parsed.keys)) {
        res.writeHead(400).end('expected {"keys": [{"id":..., "key":...}, ...]}');
        return;
      }
      if (!onetimePrekeyPools.has(mailboxId)) onetimePrekeyPools.set(mailboxId, []);
      touchMailbox(mailboxId);
      const pool = onetimePrekeyPools.get(mailboxId);
      for (const entry of parsed.keys) {
        if (pool.length >= MAX_ONETIME_POOL_SIZE) break;
        if (typeof entry.id === 'string' && typeof entry.key === 'string') {
          pool.push({ id: entry.id, key: entry.key });
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ poolSize: pool.length }));
    } catch (e) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  if (onetimeMatch && req.method === 'GET') {
    const mailboxId = onetimeMatch[1];
    const pool = onetimePrekeyPools.get(mailboxId) || [];
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ poolSize: pool.length }));
    return;
  }

  // FCM bu röle sürümünde yoktur (yalnızca ana röle Firebase anahtarını taşır).
  if (/^\/fcm-token\//.test(url.pathname)) {
    res.writeHead(501, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'FCM bu rölede desteklenmiyor' }));
    return;
  }

  // --- Listen-token registration (see the WS `listen` handler further below) ---
  //
  // The always-on background notification service needs to hold a live `?listen=` socket
  // open for your mailbox WHILE THE VAULT IS LOCKED, since that's exactly when background
  // delivery matters most - it has no access to the identity's private Ed25519 signing key
  // in that state (that key only ever lives behind the PIN-derived vault key), so it can't
  // produce a fresh signed proof per connection the way a mailbox pull does. Instead, the
  // app registers a random opaque bearer token here ONCE, while unlocked, under a normal
  // signed owner-proof (purpose 'listen-token-register') - proving only the identity holder
  // could ever set or replace this mailbox's token - and then the locked background service
  // presents that already-issued token on the socket itself. A stolen token lets someone
  // hijack the live-wake-up socket for that one mailbox (same class of exposure the
  // previously-unauthenticated `listen` had for everyone), but nothing else: it can't be
  // used to pull, decrypt, or send anything, and rotates the moment the app registers a new
  // one (at most one token is honored per mailbox at a time).
  const listenTokenMatch = url.pathname.match(/^\/listen-token\/([a-f0-9]{64})$/);

  if (listenTokenMatch && req.method === 'POST') {
    const mailboxId = listenTokenMatch[1];
    const auth = checkMailboxAuth(
      mailboxId,
      url.searchParams.get('ts'),
      url.searchParams.get('nonce'),
      url.searchParams.get('sig'),
      'listen-token-register'
    );
    if (!auth.ok) {
      res.writeHead(auth.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: auth.message }));
      return;
    }
    try {
      const body = await readBody(req, MAX_LISTEN_TOKEN_BYTES);
      const parsed = JSON.parse(body.toString('utf8'));
      if (typeof parsed.token !== 'string' || parsed.token.length < 16 || parsed.token.length > 200) {
        res.writeHead(400).end('expected {"token": "..."} (16-200 chars)');
        return;
      }
      listenTokens.set(mailboxId, parsed.token);
      touchMailbox(mailboxId);
      res.writeHead(200).end('ok');
    } catch (e) {
      res.writeHead(400).end('bad request');
    }
    return;
  }

  // Simple health check endpoint so hosting providers can verify the service is alive.
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('Yalvach gönüllü röle çalışıyor.\n');
});

const wss = new WebSocketServer({ server, maxPayload: MAX_WS_FRAME_BYTES });

wss.on('connection', (ws, req) => {
  const clientIp = getClientIp(req);
  if (isRateLimited(wsConnectCounts, clientIp, WS_CONNECT_RATE_LIMIT, WS_CONNECT_RATE_WINDOW_MS)) {
    ws.close(1013, 'too many connections, slow down');
    return;
  }

  let url;
  try {
    url = new URL(req.url, 'http://relay');
  } catch (e) {
    ws.close(1008, 'bad request');
    return;
  }

  const listenMailboxId = url.searchParams.get('listen');
  if (listenMailboxId) {
    if (!MAILBOX_ID_RE.test(listenMailboxId)) {
      ws.close(1008, 'invalid mailbox id');
      return;
    }
    // Requires the bearer token registered via POST /listen-token/:id (see that handler's
    // doc comment for why a bearer token is used here instead of a per-connection signed
    // proof). Previously this had NO check at all: anyone who knew a victim's mailboxId -
    // not a secret, shared via pairing/QR - could open `?listen=<their id>` themselves and
    // silently steal their live wake-up socket (map.set() just overwrote whoever was there),
    // downgrading the real owner to slow polling and, as a side effect, letting the attacker
    // learn the *timing* of every message the victim receives via traffic analysis.
    const registeredToken = listenTokens.get(listenMailboxId);
    const suppliedToken = url.searchParams.get('token');
    const tokensMatch =
      typeof registeredToken === 'string' &&
      typeof suppliedToken === 'string' &&
      registeredToken.length === suppliedToken.length &&
      crypto.timingSafeEqual(Buffer.from(registeredToken), Buffer.from(suppliedToken));
    if (!tokensMatch) {
      ws.close(1008, 'missing or invalid listen token - register one via POST /listen-token/:id first');
      return;
    }
    // Only one live listener per mailbox at a time - a fresh connection (e.g. app
    // reopened) simply replaces whatever stale one was registered before.
    listeners.set(listenMailboxId, ws);
    ws.on('close', () => {
      if (listeners.get(listenMailboxId) === ws) {
        listeners.delete(listenMailboxId);
      }
    });
    ws.on('error', () => ws.close());
    return; // this socket's only job is to sit here and receive the occasional ping
  }

  const code = url.searchParams.get('code');
  if (!code || code.length === 0 || code.length > MAX_ROOM_CODE_LEN) {
    ws.close(1008, 'invalid room code');
    return;
  }

  if (!rooms.has(code)) {
    rooms.set(code, { peers: [], createdAt: Date.now() });
  }
  const room = rooms.get(code);

  if (room.peers.length >= 2) {
    ws.close(1013, 'room full'); // two devices already paired here
    return;
  }
  room.peers.push(ws);

  ws.on('message', (data, isBinary) => {
    const other = room.peers.find((p) => p !== ws);
    if (other && other.readyState === WebSocket.OPEN) {
      other.send(data, { binary: isBinary });
    }
  });

  ws.on('close', () => {
    room.peers = room.peers.filter((p) => p !== ws);
    room.peers.forEach((p) => p.close());
    if (room.peers.length === 0) {
      rooms.delete(code);
    }
  });

  ws.on('error', () => {
    ws.close();
  });
});

// Sweep abandoned single-peer file-transfer rooms, expire very old undelivered mailbox
// messages, and clean up expired signed-pull nonce records, so memory doesn't grow forever.
setInterval(() => {
  const now = Date.now();

  for (const [code, room] of rooms.entries()) {
    if (room.peers.length < 2 && now - room.createdAt > ROOM_TIMEOUT_MS) {
      room.peers.forEach((p) => p.close());
      rooms.delete(code);
    }
  }

  for (const [mailboxId, queue] of mailboxes.entries()) {
    const fresh = queue.filter((item) => now - item.ts < MAILBOX_MESSAGE_MAX_AGE_MS);
    if (fresh.length !== queue.length) {
      const expired = queue.filter((item) => now - item.ts >= MAILBOX_MESSAGE_MAX_AGE_MS);
      totalMailboxBytes -= expired.reduce((sum, item) => sum + item.data.length, 0);
    }
    if (fresh.length === 0) {
      mailboxes.delete(mailboxId);
    } else if (fresh.length !== queue.length) {
      mailboxes.set(mailboxId, fresh);
    }
  }

  for (const [ip, entry] of globalRequestCounts.entries()) {
    if (now - entry.windowStart > GLOBAL_RATE_WINDOW_MS) {
      globalRequestCounts.delete(ip);
    }
  }

  for (const [ip, entry] of wsConnectCounts.entries()) {
    if (now - entry.windowStart > WS_CONNECT_RATE_WINDOW_MS) {
      wsConnectCounts.delete(ip);
    }
  }

  for (const [mailboxId, seen] of usedAuthNonces.entries()) {
    for (const [nonce, expiresAt] of seen.entries()) {
      if (now > expiresAt) seen.delete(nonce);
    }
    if (seen.size === 0) usedAuthNonces.delete(mailboxId);
  }

  for (const [mailboxId, entry] of presignAttempts.entries()) {
    if (now - entry.windowStart > PRESIGN_RATE_WINDOW_MS) {
      presignAttempts.delete(mailboxId);
    }
  }

  for (const [mailboxId, entry] of mailboxPostAttempts.entries()) {
    if (now - entry.windowStart > MAILBOX_POST_RATE_WINDOW_MS) {
      mailboxPostAttempts.delete(mailboxId);
    }
  }
}, 60 * 1000);

// ---------------------------------------------------------------------------------------
// (pre17) KALICILIK: bellekteki durumu diske yazar ve açılışta geri yükler.
// Neden: bellekte tutulan imza anahtarları, ön anahtar paketleri, bekleyen mesajlar ve kod listesi,
// sunucu her yeniden başladığında siliniyordu (istemcilerde "401 no signing key" ve kaybolan mesajlar).
// Dosya yolu STATE_FILE ortam değişkeniyle verilir. ÖNEMLİ: dosya KALICI bir diskte olmalıdır
// (VPS diski ya da Render "persistent disk"); ücretsiz Render'ın geçici diski her yeniden başlatmada silinir.
// İçerik: uçtan uca şifreli zarflar, genel anahtarlar, FCM jetonları, dinleme jetonları, yükseltme kodları.
// Dosya yalnızca sahibi tarafından okunabilir (0600) yazılır.
// ---------------------------------------------------------------------------------------
const fs = require('fs');
const pathMod = require('path');
const STATE_FILE = process.env.STATE_FILE || pathMod.join(__dirname, 'relay-state.json');
const STATE_SAVE_INTERVAL_MS = 15 * 1000;
let lastStateHash = '';

function snapshotState() {
  const b64 = (buf) => Buffer.from(buf).toString('base64');
  const out = { v: 1, savedAt: Date.now(), mailboxes: {}, prekeyBundles: {}, onetimePrekeyPools: {},
    signPublicKeys: {}, listenTokens: {}, usedAuthNonces: {}, lru: [], ratings: {} };
  for (const [id, q] of mailboxes) out.mailboxes[id] = q.map((i) => ({ d: b64(i.data), ts: i.ts }));
  for (const [id, v] of prekeyBundles) out.prekeyBundles[id] = b64(v);
  for (const [id, v] of onetimePrekeyPools) out.onetimePrekeyPools[id] = v;
  for (const [id, v] of signPublicKeys) out.signPublicKeys[id] = b64(v);
  for (const [id, v] of listenTokens) out.listenTokens[id] = v;
  const now = Date.now();
  for (const [id, m] of usedAuthNonces) {
    const live = {};
    for (const [nonce, exp] of m) if (exp > now) live[nonce] = exp;
    if (Object.keys(live).length > 0) out.usedAuthNonces[id] = live;
  }
  for (const id of mailboxLru.keys()) out.lru.push(id);
  for (const [seller, per] of ratings) out.ratings[seller] = Array.from(per.values());
  return out;
}

function saveState() {
  try {
    const snap = snapshotState();
    const body = JSON.stringify({ ...snap, savedAt: 0 });
    const hash = crypto.createHash('sha256').update(body).digest('hex');
    if (hash === lastStateHash) return; // değişiklik yok, diske yazma
    snap.savedAt = Date.now();
    const tmp = STATE_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(snap), { mode: 0o600 });
    fs.renameSync(tmp, STATE_FILE); // atomik: yarım dosya kalmaz
    lastStateHash = hash;
  } catch (err) {
    console.error('[state] kaydedilemedi:', err);
  }
}

function loadState() {
  try {
    if (!fs.existsSync(STATE_FILE)) { console.log('[state] kayıtlı durum yok, boş başlanıyor'); return; }
    const snap = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    if (!snap || snap.v !== 1) { console.error('[state] bilinmeyen biçim, yok sayıldı'); return; }
    for (const [id, q] of Object.entries(snap.mailboxes || {})) {
      const items = q.map((i) => ({ data: Buffer.from(i.d, 'base64'), ts: i.ts }));
      mailboxes.set(id, items);
      totalMailboxBytes += items.reduce((sum, i) => sum + i.data.length, 0);
    }
    for (const [id, v] of Object.entries(snap.prekeyBundles || {})) prekeyBundles.set(id, Buffer.from(v, 'base64'));
    for (const [id, v] of Object.entries(snap.onetimePrekeyPools || {})) onetimePrekeyPools.set(id, v);
    for (const [id, v] of Object.entries(snap.signPublicKeys || {})) signPublicKeys.set(id, Buffer.from(v, 'base64'));
    for (const [id, v] of Object.entries(snap.listenTokens || {})) listenTokens.set(id, v);
    for (const [id, m] of Object.entries(snap.usedAuthNonces || {})) usedAuthNonces.set(id, new Map(Object.entries(m)));
    for (const id of snap.lru || []) mailboxLru.set(id, Date.now());
    for (const [seller, list] of Object.entries(snap.ratings || {})) {
      const per = new Map();
      for (const r of list) if (r && typeof r.offerId === 'string') per.set(r.offerId, r);
      if (per.size > 0) { ratings.set(seller, per); totalRatings += per.size; }
    }
    console.log(`[state] yüklendi: ${mailboxes.size} posta kutusu, ${signPublicKeys.size} imza anahtarı, ${ratings.size} satıcı oyu`);
  } catch (err) {
    console.error('[state] yüklenemedi (boş başlanıyor):', err);
  }
}

loadState();
setInterval(saveState, STATE_SAVE_INTERVAL_MS);
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => { console.log(`[state] ${sig}: kaydediliyor`); lastStateHash = ''; saveState(); process.exit(0); });
}

server.listen(PORT, () => {
  console.log(`Yalvach gönüllü röle dinliyor, port ${PORT}`);
});
