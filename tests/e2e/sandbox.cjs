const { spawn } = require("node:child_process");
const dgram = require("node:dgram");
const { once } = require("node:events");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

const repo = path.resolve(__dirname, "../..");
const binary = path.resolve(process.env.ZTECLASH_BIN || path.join(repo, "target/debug/zteclash"));
const host = "127.0.0.1";

async function ports() {
  const servers = [];
  try {
    for (let i = 0; i < 4; i++) {
      const server = net.createServer().listen(0, host);
      servers.push(server);
      await once(server, "listening");
    }
    return servers.map((s) => s.address().port);
  } finally {
    for (const server of servers) server.close();
  }
}

// A deterministic upstream. No public DNS queries or working proxy nodes are needed.
function answer(query) {
  if (query.length < 17) return;
  const reply = Buffer.from(query);
  reply.writeUInt16BE(0x8180, 2);
  if (query.readUInt16BE(query.length - 4) !== 1) return reply;
  reply.writeUInt16BE(1, 6);
  const record = Buffer.from([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 17]);
  return Buffer.concat([reply, record]);
}

async function sandbox(use, info) {
  fs.accessSync(binary, fs.constants.X_OK);
  const [web, dnsPort, redirect, mixed] = await ports();
  const root = "http://" + host + ":" + web + "/";
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "zteclash-ci-"));
  const udp = dgram.createSocket("udp4");
  const log = info.outputPath("core.log");
  let child;
  const stop = async () => {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const exited = once(child, "exit");
    child.kill("SIGTERM");
    const timeout = setTimeout(() => child.kill("SIGKILL"), 3000);
    try {
      await exited;
    } finally {
      clearTimeout(timeout);
    }
  };
  try {
    udp.on("message", (data, from) => {
      const reply = answer(data);
      if (reply) udp.send(reply, from.port, from.address);
    });
    udp.bind(0, host);
    await once(udp, "listening");
    const upstream = host + ":" + udp.address().port;
    const restart = async () => {
      await stop();
      child = spawn(binary, [], {
        cwd: repo,
        env: {
          PATH: process.env.PATH,
          RPKG_LAN_IP: host,
          RPKG_ADMIN_PORT: String(web),
          RPKG_PLUGIN_DNS_PORT: String(dnsPort),
          RPKG_REDIRECT_TCP_PORT: String(redirect),
          RPKG_UPSTREAM_DNS: upstream,
          RPKG_DATA_DIR: dir,
          RPKG_PKG_DIR: repo,
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      for (const stream of [child.stdout, child.stderr]) {
        stream.on("data", (data) => fs.appendFileSync(log, data));
      }
      await once(child, "spawn");
      for (let i = 0; i < 100; i++) {
        if (child.exitCode !== null || child.signalCode !== null)
          throw Error("ZTEClash exited during startup");
        try {
          const res = await fetch(root + "health", { signal: AbortSignal.timeout(2000) });
          if (res.ok && (await res.json()).ok) return;
        } catch {
          /* Listener not bound yet. */
        }
        await delay(50);
      }
      throw Error("ZTEClash health check timed out");
    };
    await restart();
    await use({ root, dir, dnsPort, mixed, upstream, restart });
  } finally {
    await stop();
    udp.close();
    fs.rmSync(dir, { recursive: true, force: true });
    if (info.status !== info.expectedStatus && fs.existsSync(log)) {
      await info.attach("core log", { path: log, contentType: "text/plain" });
    }
  }
}

module.exports = sandbox;
