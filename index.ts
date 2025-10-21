import { getKeysFromMnemonic } from "./getKeyFromMnemonic.js";

const rawInput = process.argv[2] ?? "";
const startIndex = parseInt(process.argv[3] ?? "0", 10);
const count = parseInt(process.argv[4] ?? "10", 2);

(async () => {
  await getKeysFromMnemonic(rawInput, startIndex, count);
})().catch((e) => {
  console.error(e.stack || e.message || e);
  process.exit(1);
});
