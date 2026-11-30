import { createCipheriv } from "node:crypto";

export function seal(key: Buffer, iv: Buffer) {
  return createCipheriv("aes-256-gcm", key, iv);
}
