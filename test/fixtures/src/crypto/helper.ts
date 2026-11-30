import { createHash } from "node:crypto";

// The one place hashing is meant to happen.
export const digest = (data: string) => createHash("sha256").update(data).digest("hex");
