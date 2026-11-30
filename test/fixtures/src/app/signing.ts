import { generateKeyPairSync, createSign } from "node:crypto";

export const keys = generateKeyPairSync("ed25519");

export function sign(data: Buffer, pem: string) {
  return createSign("RSA-SHA256").update(data).sign(pem);
}
