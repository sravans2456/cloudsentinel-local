const subtle = crypto.subtle;
const utf8 = new TextEncoder();
const rsa = { name: "RSA-OAEP", hash: "SHA-256" };
const aes = { name: "AES-GCM", length: 256 };
export function encode(bytes) {
  const data = new Uint8Array(bytes);
  const blocks = [];
  for (let i = 0; i < data.length; i += 16384) blocks.push(String.fromCharCode(...data.subarray(i, i + 16384)));
  return btoa(blocks.join(""));
}
export const decode = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export async function credentials(name, password) {
  const input = await subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await subtle.deriveBits({name:"PBKDF2", hash:"SHA-256",
    iterations:600000, salt:utf8.encode("CloudSentinel/v1/" + name)}, input, 512));
  const proof = Array.from(bits.slice(0,32), n => n.toString(16).padStart(2,"0")).join("");
  const vaultKey = await subtle.importKey("raw",bits.slice(32),aes,false,["encrypt","decrypt"]);
  bits.fill(0);
  return {proof,vaultKey};
}
export async function generateIdentity(vaultKey) {
  const pair = await subtle.generateKey({...rsa,modulusLength:3072,publicExponent:new Uint8Array([1,0,1])},true,["wrapKey","unwrapKey"]);
  const raw = await subtle.exportKey("pkcs8",pair.privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await subtle.encrypt({name:"AES-GCM",iv},vaultKey,raw));
  const vault = new Uint8Array(12 + encrypted.length);
  vault.set(iv); vault.set(encrypted,12);
  return {public:encode(await subtle.exportKey("spki",pair.publicKey)),vault:encode(vault)};
}
export async function unlock(vault,vaultKey) {
  const bytes = decode(vault);
  const raw = await subtle.decrypt({name:"AES-GCM",iv:bytes.slice(0,12)},vaultKey,bytes.slice(12));
  return subtle.importKey("pkcs8",raw,rsa,false,["unwrapKey"]);
}
export async function wrap(key,publicKey) {
  const recipient = await subtle.importKey("spki",decode(publicKey),rsa,false,["wrapKey"]);
  return encode(await subtle.wrapKey("raw",key,recipient,rsa));
}
export async function unwrap(envelope,privateKey,exportable=false) {
  return subtle.unwrapKey("raw",decode(envelope),privateKey,rsa,aes,exportable,["decrypt"]);
}
export async function encrypt(bytes,publicKey) {
  const key = await subtle.generateKey(aes,true,["encrypt","decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const start = performance.now();
  const data = await subtle.encrypt({name:"AES-GCM",iv},key,bytes);
  const ms = performance.now()-start;
  return {data:encode(data),iv:encode(iv),wrapped:await wrap(key,publicKey),ms};
}
export async function decrypt(bundle,privateKey) {
  const key = await unwrap(bundle.wrapped,privateKey);
  return subtle.decrypt({name:"AES-GCM",iv:decode(bundle.iv)},key,decode(bundle.data));
}
