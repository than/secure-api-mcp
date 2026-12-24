import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { gzipSync } from "node:zlib";

vi.mock("../security/audit.js");
vi.mock("../security/url-validator.js");
vi.mock("../env-loader.js");
vi.mock("../security/path-validator.js");

import { validateUrl } from "../security/url-validator.js";
import { loadEnvChecked } from "../env-loader.js";
import { validateProjectDir } from "../security/path-validator.js";
import { apiCall } from "./api-call.js";

// `.invalid` never resolves, so a request arrives only through the pinned IP.
const HOST = "pinned.invalid";
const TOKEN = "network-test-token-value";

let server: Server;
let base: string;

beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === "/slow") return;
    if (req.url === "/redirect") {
      res.writeHead(302, { location: "/echo" }).end();
      return;
    }
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      res.writeHead(200, { "content-encoding": "gzip" });
      res.end(
        gzipSync(
          JSON.stringify({
            method: req.method,
            url: req.url,
            host: req.headers.host,
            auth: req.headers.authorization,
            body,
          })
        )
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://${HOST}:${(server.address() as AddressInfo).port}`;
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
});

beforeEach(() => {
  vi.mocked(validateProjectDir).mockReturnValue({ valid: true });
  vi.mocked(validateUrl).mockResolvedValue({ allowed: true, resolvedIp: "127.0.0.1" });
  vi.mocked(loadEnvChecked).mockReturnValue({ env: { API_TOKEN: TOKEN } });
});

const call = (path: string, extra: Partial<Parameters<typeof apiCall>[0]> = {}) =>
  apiCall({
    project_dir: "/project",
    url: `${base}${path}`,
    method: "GET",
    timeout_ms: 5000,
    ...extra,
  });

describe("apiCall - over a real socket", () => {
  it("sends the request to the pinned IP and redacts the reflected secret", async () => {
    const result = await call("/echo", {
      method: "POST",
      headers: { Authorization: "Bearer {{API_TOKEN}}" },
      body: "payload",
    });

    expect(result.status, result.body).toBe(200);
    expect(JSON.parse(result.body)).toEqual({
      method: "POST",
      url: "/echo",
      host: new URL(base).host,
      auth: "Bearer [REDACTED:API_TOKEN]",
      body: "payload",
    });
  });

  it("re-validates a redirect hop before following it", async () => {
    const result = await call("/redirect");

    expect(result.status, result.body).toBe(200);
    expect(JSON.parse(result.body).url).toBe("/echo");
    expect(validateUrl).toHaveBeenLastCalledWith(`${base}/echo`);
  });

  it("reports a timeout when the server never responds", async () => {
    const result = await call("/slow", { timeout_ms: 100 });

    expect(result.body).toBe("Fetch failed: Request timed out after 100ms");
  });
});
