import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { handle } from "./lib/api.ts";
import { directory } from "./lib/identity/directory.ts";
import { seedIfEmpty } from "./lib/seed.ts";

seedIfEmpty();
// Reports an unmapped identity field group at startup rather than on the first request.
await directory.getEmployee("startup-check").catch((e: Error) => console.error(`Identity server check: ${e.message}`));

const page = new URL("./page.html", import.meta.url);
const port = Number(process.env.PORT ?? 3000);
const SAFE = {
  "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

createServer(async (req, res) => {
  if (!req.url?.startsWith("/api/")) {
    const known = ["/", "/request", "/action"].includes(req.url ?? "");
    res.writeHead(known ? 200 : 404, { ...SAFE, "content-type": "text/html; charset=utf-8" });
    return void res.end(known ? readFileSync(page) : "Not found");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 3_000_000) return void res.writeHead(413).end();
    chunks.push(c);
  }
  const out = await handle(
    new Request(`http://localhost${req.url}`, {
      method: req.method,
      headers: { cookie: req.headers.cookie ?? "", "content-type": req.headers["content-type"] ?? "" },
      body: req.method === "POST" ? Buffer.concat(chunks) : undefined,
    }),
  );
  res.writeHead(out.status, { ...SAFE, ...Object.fromEntries(out.headers) }).end(Buffer.from(await out.arrayBuffer()));
}).listen(port, "127.0.0.1", () => console.log(`HelpDesk Shield: http://localhost:${port}`));
