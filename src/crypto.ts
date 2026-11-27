const encoder = new TextEncoder();
// Per-isolate SHA-256 memo (COST-19): steady widget polling recomputes
// identical visitor/IP hashes every 2.5s per visitor, and client retries
// recompute identical request ids. Cap bounds isolate memory: entries are
// short ASCII keys + 64 hex chars, FIFO-evicted. Origin: 512 covers ~8min
// of per-visitor polling keys per isolate at 2 concurrent hash shapes.
const DIGEST_CACHE_MAX=512;
const digestCache=new Map<string,string>();
export async function digest(value: string): Promise<string> {
  const hit=digestCache.get(value);
  if(hit!==undefined)return hit;
  const out=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
  if(digestCache.size>=DIGEST_CACHE_MAX)digestCache.delete(digestCache.keys().next().value!);
  digestCache.set(value,out);
  return out;
}
export function equalDigest(a:string,b:string):boolean {
  if (a.length !== 64 || b.length !== 64) return false;
  return crypto.subtle.timingSafeEqual(encoder.encode(a),encoder.encode(b));
}
// Per-isolate memo of imported AES-GCM keys (COST-18): seal/open run on
// every echo/sync leg, and base64-decode + importKey on each call is pure
// overhead for a key that never changes per isolate. Failures evict so a
// bad key never poisons the cache.
const keyCache=new Map<string,Promise<CryptoKey>>();
async function key(secret:string):Promise<CryptoKey> {
  if (!secret) throw new Error('proxy_encryption_not_configured');
  const hit=keyCache.get(secret);
  if(hit)return hit;
  const pending=(async()=>{
    const bytes=Uint8Array.from(atob(secret),c=>c.charCodeAt(0));
    if(bytes.length!==32) throw new Error('proxy_encryption_key_invalid');
    return crypto.subtle.importKey('raw',bytes,'AES-GCM',false,['encrypt','decrypt']);
  })();
  keyCache.set(secret,pending);
  pending.catch(()=>{if(keyCache.get(secret)===pending)keyCache.delete(secret);});
  return pending;
}
export async function seal(secret:string,context:string,value:unknown):Promise<string> {
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode(context)},await key(secret),encoder.encode(JSON.stringify(value))));
  return JSON.stringify({v:1,iv:Array.from(iv),ct:btoa(String.fromCharCode(...ciphertext))});
}
export async function open<T>(secret:string,context:string,value:string,nextSecret?:string):Promise<T> {
  const envelope=JSON.parse(value);
  if(envelope.v!==1 || !Array.isArray(envelope.iv) || envelope.iv.length!==12 || typeof envelope.ct!=='string') throw new Error('invalid_proxy_envelope');
  // Rotation: seal() always uses the current key; open() falls back to the
  // previous key (PROXY_ENCRYPTION_KEY_NEXT) so rows sealed before rotation
  // keep decrypting. Rotate by putting the old key as _NEXT, then the new
  // key as current; remove _NEXT once all rows have rolled (visitors 8h,
  // events 7d retention). Malformed envelopes throw before any key use.
  const attempt=async (s:string):Promise<T>=>{
    const plaintext=await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(envelope.iv),additionalData:encoder.encode(context)},await key(s),Uint8Array.from(atob(envelope.ct),c=>c.charCodeAt(0)));
    return JSON.parse(new TextDecoder().decode(plaintext));
  };
  try{
    return await attempt(secret);
  }catch(first){
    if(!nextSecret)throw first;
    return await attempt(nextSecret);
  }
}
export async function boundedBody(request:Request,max=65536):Promise<string> {
  if(Number(request.headers.get('Content-Length')||0)>max) throw new Error('body_too_large');
  const reader=request.body?.getReader(); if(!reader) return '';
  const chunks:Uint8Array[]=[];let length=0;
  while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>max){await reader.cancel();throw new Error('body_too_large');}chunks.push(value);}
  const bytes=new Uint8Array(length);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
  return new TextDecoder('utf-8',{fatal:true,ignoreBOM:false}).decode(bytes);
}
