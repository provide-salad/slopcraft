// SPDX-License-Identifier: GPL-3.0-or-later
// rcon_test.js — standalone RCON connectivity check for vanilla_gm (25614).
// Vanilla RCON packet types (NOT Source): login request = 3, command
// request = 2; auth-success response echoes the login id with type 2.
// Usage: PATH="/home/.local/node/bin:$PATH" node tools/rcon_test.js
const net = require("net");

const sock = net.createConnection({ host: "127.0.0.1", port: 25614 }, () => {
  console.log("connected");
  const pass = process.env.RCON_PASS;
  const body = Buffer.alloc(13 + Buffer.byteLength(pass));
  body.writeInt32LE(body.length - 4, 0);
  body.writeInt32LE(1, 4);
  body.writeInt32LE(3, 8);          // type 3 = login
  body.write(pass, 12);
  body[body.length - 1] = 0;
  sock.write(body);
  console.log("login sent (type 3)");
});

let buf = Buffer.alloc(0);
let phase = "auth";
sock.on("data", (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4) {
    const len = buf.readInt32LE(0);
    if (buf.length < len + 4) break;
    const pkt = buf.subarray(4, len + 4);
    buf = buf.subarray(len + 4);
    const id = pkt.readInt32LE(0);
    const type = pkt.readInt32LE(4);
    const payload = pkt.subarray(8, pkt.length - 1).toString();
    console.log(`packet: id=${id} type=${type} payload=${JSON.stringify(payload)}`);
    if (phase === "auth" && type === 2 && id === 1) {
      phase = "cmd";
      const cmd = "list";
      const b2 = Buffer.alloc(13 + Buffer.byteLength(cmd));
      b2.writeInt32LE(b2.length - 4, 0);
      b2.writeInt32LE(2, 4);
      b2.writeInt32LE(2, 8);        // type 2 = command
      b2.write(cmd, 12);
      b2[b2.length - 1] = 0;
      sock.write(b2);
      console.log("command sent (type 2, id 2)");
    } else if (phase === "cmd") {
      console.log("command response received — RCON works");
      sock.end();
      process.exit(0);
    }
  }
});
sock.on("error", (e) => console.log("error:", e.message));
sock.on("close", () => { console.log("closed"); process.exit(phase === "cmd" ? 0 : 1); });
setTimeout(() => { console.log("timeout (phase=" + phase + ")"); sock.destroy(); process.exit(1); }, 10000);