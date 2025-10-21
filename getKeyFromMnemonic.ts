// deps: npm i viem @scure/bip39 @scure/bip32 tronweb @cosmjs/proto-signing
// dev:  npm i -D tsx typescript
// run:  npx tsx getKeyFromMnemonic.ts "<mnemonic_or_seedhex>" 1 5
// env:  COIN=<BIP44 coin type; default 60>
//       SERVER_URL=<GET endpoint; returns JSON with seedHex|seed|data.seedHex|data.seed>
//       SERVER_HEADERS='{"Authorization":"Bearer XXX"}' (optional)

import { bytesToHex, hexToBytes, isHex } from "viem/utils";
import { privateKeyToAccount } from "viem/accounts";
import * as bip39 from "@scure/bip39";
import { HDKey } from "@scure/bip32";
import { createHash } from "crypto";

import { TronWeb } from "tronweb";

import { DirectSecp256k1Wallet } from "@cosmjs/proto-signing";

// ---------- CLI args ----------
const COIN = process.env.EVM_COIN ?? "60";
const ACCOUNT = "0";
const CHANGE = "0";
const SERVER_URL = process.env.SERVER_URL ?? "";

// ---------- utils ----------
const normalizeMnemonic = (m: string) => m.trim().replace(/\s+/g, " ");
export function toMnemonicHash(mnemonic: string): string {
  const normalized = normalizeMnemonic(mnemonic);
  const hash = createHash("sha256")
    .update(Buffer.from(normalized, "utf8"))
    .digest("hex");
  return hash; // '0x' 제외한 hex 문자열
}
const looksLikeHex = (s: string) => {
  const t = s.startsWith("0x") ? s.slice(2) : s;
  return /^[0-9a-fA-F]+$/.test(t);
};

function parseSeedBytes(input: string): Uint8Array {
  const cleaned = String(input)
    .trim()
    .replace(/^"+|"+$/g, "")
    .replace(/\s+/g, "");
  if (looksLikeHex(cleaned)) {
    const hex = cleaned.startsWith("0x") ? cleaned : `0x${cleaned}`;
    return hexToBytes(hex as `0x${string}`);
  }
  try {
    return new Uint8Array(Buffer.from(cleaned, "base64"));
  } catch {}
  throw new Error(`unrecognized seed format`);
}

async function fetchPassphaseFromServer(mnemonicHash: string): Promise<string> {
  if (!SERVER_URL) throw new Error("SERVER_URL not set");
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (process.env.SERVER_HEADERS)
    Object.assign(headers, JSON.parse(process.env.SERVER_HEADERS));

  // Node 18+ 에서 fetch 제공. 만약 18 미만이면 node-fetch 폴리필 추가 필요.
  const res = await fetch(`${SERVER_URL}?hash=${mnemonicHash}`, {
    method: "GET",
    headers,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`server ${res.status}: ${text}`);
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`invalid JSON from server: ${text}`);
  }

  const serverPassphrase = json?.text;

  if (!serverPassphrase) throw new Error("seed not found in server response");
  return serverPassphrase;
}

function hdFromSeed(seed: Uint8Array) {
  if (seed.length < 16 || seed.length > 64)
    throw new Error(`invalid seed length: ${seed.length} bytes`);
  return HDKey.fromMasterSeed(seed);
}

async function hdFromInput(input: string): Promise<HDKey> {
  // hex seed 직접 입력 케이스: 32 bytes(64 hex) 또는 64 bytes(128 hex) 허용
  const hexNo0x = input.startsWith("0x") ? input.slice(2) : input;
  if (
    looksLikeHex(hexNo0x) &&
    (hexNo0x.length === 64 || hexNo0x.length === 128)
  ) {
    return hdFromSeed(
      hexToBytes(
        (input.startsWith("0x") ? input : `0x${input}`) as `0x${string}`
      )
    );
  }

  // mnemonic 경로
  const m = normalizeMnemonic(input);
  if (process.env.STRICT_VALIDATE === "1") {
    const wc = m.split(" ").filter(Boolean).length;
    if (![12, 15, 18, 21, 24].includes(wc))
      throw new Error("invalid mnemonic length");
  }
  if (SERVER_URL) {
    const hashedMnemonic = toMnemonicHash(m);
    console.log(
      `Fetching seed from server for mnemonic hash: ${hashedMnemonic}`
    );
    const passphase = await fetchPassphaseFromServer(hashedMnemonic);
    const seed = bip39.mnemonicToSeedSync(m, passphase);
    return hdFromSeed(seed);
  }
  const seed = bip39.mnemonicToSeedSync(m); // 기본 영어 wordlist
  return hdFromSeed(seed);
}

function assertPrivHex(h: string): asserts h is `0x${string}` {
  if (typeof h !== "string") throw new Error("privateKey is not a string");
  if (!isHex(h)) throw new Error(`privateKey not hex: ${h}`);
  if (h.length !== 66)
    throw new Error(`privateKey length != 66: ${h.length} (${h})`);
}

// BIP44 path for Tron: m/44'/195'/account'/change/index
function deriveChildPrivkey(
  master: HDKey,
  index: number = 0,
  coin: number | string = 195,
  account: number | string = 0,
  change: number | string = 0
) {
  const path = `m/44'/${coin}'/${account}'/${change}/${index}`;
  const child = master.derive(path);
  if (!child.privateKey) throw new Error(`neutered node at ${path}`);
  return { path, priv: child.privateKey }; // Uint8Array
}

function evmKeysFromHdKey(master: HDKey, index: number) {
  const { path, priv } = deriveChildPrivkey(
    master,
    index,
    COIN,
    ACCOUNT,
    CHANGE
  );
  const privHex = bytesToHex(priv) as `0x${string}`;
  assertPrivHex(privHex);

  const account = privateKeyToAccount(privHex);
  console.log(`${path}(EVM)`);
  console.log(`  privateKey: ${privHex}`);
  console.log(`  address:    ${account.address}`);
}

function tronKeysFromHdKey(master: HDKey, index: number) {
  const { path, priv } = deriveChildPrivkey(
    master,
    index,
    195,
    ACCOUNT,
    CHANGE
  );
  const privHex = bytesToHex(priv)?.slice(2);
  if (!/^[0-9a-fA-F]{64}$/.test(privHex)) throw new Error("invalid priv hex");
  const account = TronWeb.address.fromPrivateKey(privHex); // '0x' 제거한 hex 문자열
  console.log(`${path}(TRON)`);
  console.log(`  privateKey: ${privHex}`);
  console.log(`  address:    ${account}`);
}

async function cosmosKeysFromHdKey(master: HDKey, index: number) {
  const prefix = "cosmos";
  const { path, priv } = deriveChildPrivkey(
    master,
    index,
    118,
    ACCOUNT,
    CHANGE
  );
  const privHex = bytesToHex(priv)?.slice(2);
  const wallet = await DirectSecp256k1Wallet.fromKey(priv, prefix);
  const [acc] = await wallet.getAccounts();

  // Cosmos address derivation requires additional steps (not implemented here)
  console.log(`${path}(Cosmos)`);
  console.log(`  privateKey: ${privHex}`);
  console.log(`  address:    ${acc.address}`);
}

// ---------- main ----------
export async function getKeysFromMnemonic(
  mnemonic: string,
  startIndex = 0,
  count = 2
) {
  if (!mnemonic) throw new Error("mnemonic or seedHex required");
  const master = await hdFromInput(mnemonic);

  for (let i = 0; i < count; i++) {
    const idx = startIndex + i; // 요구사항: 1부터

    evmKeysFromHdKey(master, idx);
    tronKeysFromHdKey(master, idx);
    cosmosKeysFromHdKey(master, idx);
  }
}
