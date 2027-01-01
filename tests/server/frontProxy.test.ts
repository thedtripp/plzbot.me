import { describe, it, expect, beforeEach, afterEach } from "vitest";
import net from "node:net";
import { FrontProxy, LOCAL_PORT_RANGE_START, LOCAL_PORT_RANGE_SIZE } from "../../src/server/tls-capture/frontProxy.js";

const PAYLOADS: Record<string, Buffer> = {
  "plain HTTP": Buffer.from("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
  "bytes that are not TLS": Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]),
  "half a ClientHello": Buffer.from([0x16, 3, 1, 2, 0]),
  nothing: Buffer.alloc(0),
};

let upstream: net.Server;
let proxy: FrontProxy;
let port: number;
let uncaught: Error[];
const onUncaught = (err: Error) => uncaught.push(err);

beforeEach(async () => {
  uncaught = [];
  process.on("uncaughtException", onUncaught);
  upstream = net.createServer((s) => {
    s.on("error", () => {});
    s.resume();
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  proxy = new FrontProxy({
    publicPort: 0,
    publicHost: "127.0.0.1",
    internalHost: "127.0.0.1",
    internalPort: (upstream.address() as net.AddressInfo).port,
    internalTlsServer: { on: () => {} },
  });
  port = (await proxy.listen()).port;
});

afterEach(() => {
  process.off("uncaughtException", onUncaught);
  void proxy.close();
  upstream.close();
});

/** Sends *payload*, waits, then drops the connection with a TCP reset instead of closing it. */
function sendAndReset(payload: Buffer, waitMs: number): Promise<void> {
  return new Promise((resolve) => {
    const client = net.connect(port, "127.0.0.1", () => {
      if (payload.length > 0) client.write(payload);
      setTimeout(() => {
        client.resetAndDestroy();
        setTimeout(resolve, 5);
      }, waitMs);
    });
    client.on("error", () => {});
  });
}

function plainHttpReply(): Promise<string> {
  return new Promise((resolve, reject) => {
    let reply = "";
    const client = net.connect(port, "127.0.0.1", () => client.write(PAYLOADS["plain HTTP"]!));
    client.on("data", (chunk) => (reply += chunk));
    client.on("end", () => resolve(reply));
    client.on("error", reject);
  });
}

describe("FrontProxy", () => {
  it.each(Object.keys(PAYLOADS))("survives a connection reset after %s", async (name) => {
    for (const waitMs of [0, 1, 5, 20]) {
      for (let i = 0; i < 10; i++) await sendAndReset(PAYLOADS[name]!, waitMs);
    }
    expect(uncaught).toEqual([]);
    expect(await plainHttpReply()).toContain("400 Bad Request");
  });

  it("keeps its local ports away from those the system gives to other connections", () => {
    expect(LOCAL_PORT_RANGE_START).toBeGreaterThan(1024);
    expect(LOCAL_PORT_RANGE_START + LOCAL_PORT_RANGE_SIZE).toBeLessThanOrEqual(32768);
  });
});
