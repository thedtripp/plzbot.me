import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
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
  process.on("unhandledRejection", onUncaught);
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
  process.off("unhandledRejection", onUncaught);
  void proxy.close();
  upstream.close();
});

/** The local ports that the proxy holds for connections whose handshake isn't done. */
const heldPorts = () => (proxy as unknown as { pending: Map<number, unknown> }).pending;

const upstreamConnections = () =>
  new Promise<number>((resolve, reject) => upstream.getConnections((err, n) => (err ? reject(err) : resolve(n))));

/** Sends *payload*, waits, then ends the connection: with a TCP reset, or by closing it normally. */
function sendAndLeave(payload: Buffer, waitMs: number, how: "reset" | "close" = "reset"): Promise<void> {
  return new Promise((resolve) => {
    const client = net.connect(port, "127.0.0.1", () => {
      if (payload.length > 0) client.write(payload);
      setTimeout(() => {
        if (how === "reset") client.resetAndDestroy();
        else client.end();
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
      for (let i = 0; i < 10; i++) await sendAndLeave(PAYLOADS[name]!, waitMs);
    }
    expect(uncaught).toEqual([]);
    expect(await plainHttpReply()).toContain("400 Bad Request");
  });

  it.each(
    (["reset", "close"] as const).flatMap((how) => Object.keys(PAYLOADS).map((name) => [how, name] as const)),
  )("holds nothing after a %s that follows %s", async (how, name) => {
    for (let i = 0; i < 20; i++) await sendAndLeave(PAYLOADS[name]!, i % 2 ? 5 : 0, how);
    await vi.waitFor(async () => {
      expect(heldPorts().size).toBe(0);
      expect(await upstreamConnections()).toBe(0);
    });
    expect(uncaught).toEqual([]);
  });

  it("drops only the connection it has no local port for", async () => {
    for (let i = 0; i < LOCAL_PORT_RANGE_SIZE; i++) heldPorts().set(LOCAL_PORT_RANGE_START + i, {});
    const closed = new Promise<void>((resolve) => {
      const client = net.connect(port, "127.0.0.1", () => client.write(PAYLOADS["bytes that are not TLS"]!));
      client.on("error", () => {});
      client.on("close", () => resolve());
    });
    await closed;
    expect(uncaught).toEqual([]);
    expect(await plainHttpReply()).toContain("400 Bad Request");
  });

  it("keeps its local ports away from those the system gives to other connections", () => {
    expect(LOCAL_PORT_RANGE_START).toBeGreaterThan(1024);
    expect(LOCAL_PORT_RANGE_START + LOCAL_PORT_RANGE_SIZE).toBeLessThanOrEqual(32768);
  });
});
