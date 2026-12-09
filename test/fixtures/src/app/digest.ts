import { createHash } from "node:crypto";

export const etag = (body: string) => createHash("sha1").update(body).digest("hex");
