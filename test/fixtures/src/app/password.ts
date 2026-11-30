import { scryptSync } from "node:crypto";

export const derive = (pw: string, salt: Buffer) => scryptSync(pw, salt, 64);
