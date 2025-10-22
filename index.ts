import { getKeysFromMnemonic } from "./getKeyFromMnemonic.js";

// deps: npm i viem @scure/bip39 @scure/bip32 tronweb @cosmjs/proto-signing
// dev:  npm i -D tsx typescript
// run:  npx tsx getKeyFromMnemonic.ts "<mnemonic_or_seedhex>" 1 5
// env:  COIN=<BIP44 coin type; default 60>
//       SERVER_URL=<GET endpoint; returns JSON with seedHex|seed|data.seedHex|data.seed>
//       SERVER_HEADERS='{"Authorization":"Bearer XXX"}' (optional)

const rawInput = process.argv[2] ?? "";
const startIndex = parseInt(process.argv[3] ?? "0", 10);
const count = parseInt(process.argv[4] ?? "10", 2);

(async () => {
  await getKeysFromMnemonic(rawInput, startIndex, count);
})().catch((e) => {
  console.error(e.stack || e.message || e);
  process.exit(1);
});
