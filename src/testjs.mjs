/**
 * testjs.mjs - JavaScript projection contract and native host tests.
 * Summary: Exercise real REDP2P roles through the scripting adapter.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {readFile} from "node:fs/promises";
import {createInterface} from "node:readline";
import {createServer, createConnection} from "node:net";
import {once} from "node:events";

const moduleUrl = new URL("./libredp2p.js", import.meta.url);
const source = await readFile(moduleUrl, "utf8");
const moduleBytes = Buffer.from(source + "\n//# sourceURL=" + moduleUrl.href);
const {createRedp2p} = await import("data:text/javascript;base64," +
    moduleBytes.toString("base64"));

/**
 * Expose the actual native test runner as a host adapter.
 * @return Test host instance.
 */
class Host {

    /**
     * Start the native fixture and correlate its ordered responses.
     * @return void.
     */
    constructor(command) {
        this.pending = [];
        this.dead = false;
        this.child = spawn(command[0], [
            ...command.slice(1), "--javascript-host"
        ], {stdio: ["pipe", "pipe", "inherit"]});
        this.child.stdin.on("error", error => this.abort(error));
        this.child.on("error", error => this.abort(error));
        this.exit = new Promise(resolve => {
            this.child.on("close", code => {
                this.abort(new Error("Native test host exited"));
                resolve(code);
            });
        });
        const lines = createInterface({input: this.child.stdout});
        lines.on("line", line => {
            const pending = this.pending.shift();
            if (!pending) {
                this.abort(new Error("Unexpected native host output"));
                return;
            }
            try { pending.resolve(JSON.parse(line)); }
            catch (error) { pending.reject(error); }
        });
    }

    /**
     * Reject all outstanding work on native host failure.
     * @return void.
     */
    abort(error) {
        this.dead = true;
        for (const pending of this.pending.splice(0)) pending.reject(error);
    }

    /**
     * Send a single private fixture command.
     * @return Promise resolving to the real native reply.
     */
    line(command) {
        if (this.dead) return Promise.reject(new Error("Host closed"));
        return new Promise((resolve, reject) => {
            this.pending.push({resolve, reject});
            this.child.stdin.write(command + "\n");
        });
    }

    /**
     * Translate the adapter's requests to the native fixture commands.
     * @return Promise resolving to a native result.
     */
    invoke(method, args) {
        if (method === "open") {
            const config = args.options;
            const publishing = args.role === 2 || Boolean(config.publisher);
            const peer = config.publisher || config.consumer || config;
            const indexPort = peer.index ? Number(peer.index.split(":").pop()) : 0;
            const port = args.role === 1 ? config.listen_port : config.port;
            return this.line(["open", args.role, Number(publishing),
                indexPort, peer.id || "-", peer.protocol || 0,
                port || 0, peer.max_queued_bytes || 0,
                peer.secret ? Buffer.from(peer.secret).toString("hex") : "-"
            ].join(" "));
        }
        if (method === "version") return this.line("version");
        if (["localList", "localClose", "localDelete"].includes(method))
            return this.line([method, args.role, args.endpoint || args.target,
                args.id].filter(value => value !== undefined).join(" "));
        const command = [method, args.handle];
        if (args.client !== undefined) command.push(args.client);
        if (method === "send")
            command.push(Buffer.from(args.data).toString("hex") || "-");
        return this.line(command.join(" "));
    }

    /**
     * Exit the host normally and require its store cleanup to succeed.
     * @return Promise completed after the process exits.
     */
    async close() {
        if (!this.dead) this.child.stdin.end("quit\n");
        assert.equal(await this.exit, 0);
    }
}

/**
 * Wait for application-level test evidence within a bounded deadline.
 * @return Promise resolved when the condition becomes true.
 */
async function until(predicate) {
    const deadline = Date.now() + 12000;
    while (!predicate()) {
        if (Date.now() >= deadline) throw new Error("Event deadline expired");
        await new Promise(resolve => setTimeout(resolve, 10));
    }
}

/**
 * Release the roles in dependency order even when an assertion fails.
 * @return Promise completed after all requested closes settle.
 */
async function release(roles) {
    for (const role of roles.reverse()) {
        if (role) await role.close();
    }
}

/**
 * Verify the JavaScript queue contract with deterministic native statuses.
 * @return Promise completed after backpressure and close assertions.
 */
async function pressure() {
    const events = [];
    const writes = [];
    let rejected = false;
    let stopped = false;

    /**
     * Supply one deterministic rejection followed by a capacity event.
     * @return Native-style result.
     */
    async function invoke(method, args) {
        if (method === "open")
            return {status: 0, value: {handle: "one", protocol: 1}};
        if (method === "next")
            return events.length ? {status: 0, value: events.shift()} :
                {status: 1};
        if (method === "send") {
            writes.push(args.data);
            if (!rejected) {
                rejected = true;
                events.push({type: 3, client: 0, status: 0});
                return {status: -8};
            }
            return {status: 0};
        }
        if (method === "stop") {
            stopped = true;
            events.push({type: 5, client: 0, status: 2});
            return {status: 0};
        }
        if (method === "release" || method === "shutdownWrite")
            return {status: 0};
        return {status: -1};
    }

    const redp2p = createRedp2p(invoke);
    await assert.rejects(redp2p.publish({id: "Test", index: "example.com",
        protocol: "tcp", tls: {ca: "fixture"}}), TypeError);
    await assert.rejects(redp2p.consume({id: "Test", index: "example.com",
        tcp: 9000, tls: {host: "example.com"}}), TypeError);
    await assert.rejects(redp2p.index({tls: {ca: "fixture"}}), TypeError);
    const channel = await redp2p.consume({id: "Test", index: "example.com",
        protocol: "tcp", maxQueuedBytes: 4});
    const data = Uint8Array.of(0, 2, 255);
    try {
        const sent = channel.send(data);
        data[0] = 99;
        await assert.rejects(channel.send("x"), {code: "EBUSY"});
        await sent;
        assert.deepEqual(writes, [[0, 2, 255], [0, 2, 255]]);
        await assert.rejects(channel.send("12345"), {code: "ETOOBIG"});
        await channel.shutdownWrite();
        await assert.rejects(channel.send("x"), {code: "ECLOSED"});
    } finally {
        await channel.close();
    }
    assert(stopped);
}

/**
 * Exercise direct channels with real native TCP or UDP peers.
 * @return Promise completed after exact data and lifetime checks.
 */
async function direct(redp2p, protocol, secret) {
    const roles = [];
    const errors = [];
    const clients = [];
    const first = [];
    const second = [];
    let firstEof = false;
    let firstClosed = false;
    try {
        const index = await redp2p.index();
        roles.push(index);
        const authority = "localhost:" + index.port;
        const id = protocol === "tcp" ? "scripttcp" : "scriptudp";
        const publisher = await redp2p.publish({
            index: authority, id, protocol, secret, maxQueuedBytes: 32,

            /**
             * Record a publisher runtime error.
             * @return void.
             */
            onError(error) { errors.push(error); },

            /**
             * Retain the client and echo its received data.
             * @return void.
             */
            onConnect(client) {
                clients.push(client);
                client.onReceive(data => client.send(data));
                if (protocol === "tcp")
                    client.onRemoteEof(() => client.shutdownWrite());
            }
        });
        roles.push(publisher);
        assert.equal(publisher.address, id + "@" + authority);
        assert((await redp2p.publisher.list()).includes(publisher.address));
        assert.deepEqual(await index.list(), [id]);
        const one = await redp2p.consume({
            index: authority, id, secret, maxQueuedBytes: 32,

            /**
             * Accumulate bytes received by the first consumer.
             * @return void.
             */
            onReceive(data) { first.push(...data); },

            /**
             * Record directional end of stream.
             * @return void.
             */
            onRemoteEof() { firstEof = true; },

            /**
             * Record the first consumer's final notification.
             * @return void.
             */
            onDisconnect() { firstClosed = true; },

            /**
             * Record a first consumer runtime error.
             * @return void.
             */
            onError(error) { errors.push(error); }
        });
        roles.push(one);
        const two = await redp2p.consume({
            index: authority, id, protocol, secret,

            /**
             * Accumulate bytes received by the second consumer.
             * @return void.
             */
            onReceive(data) { second.push(...data); },

            /**
             * Record a second consumer runtime error.
             * @return void.
             */
            onError(error) { errors.push(error); }
        });
        roles.push(two);
        assert.equal(one.protocol, protocol);
        await until(() => clients.length === 2);
        assert.notEqual(clients[0], clients[1]);
        await one.send(Uint8Array.of(0, 255, 1));
        await two.send(Uint8Array.of(7, 0, 9));
        await until(() => first.length === 3 && second.length === 3);
        assert.deepEqual(first, [0, 255, 1]);
        assert.deepEqual(second, [7, 0, 9]);
        await assert.rejects(one.send(new Uint8Array(33)), {code: "ETOOBIG"});
        if (protocol === "tcp") {
            await one.shutdownWrite();
            await until(() => firstEof && firstClosed);
        } else {
            await assert.rejects(one.shutdownWrite(), {code: "EINVAL"});
            await clients[0].close();
            await assert.rejects(clients[0].send("x"), {code: "ECLOSED"});
        }
        await one.close();
        await two.send(Uint8Array.of(11));
        await until(() => second.length === 4);
        assert.deepEqual(second, [7, 0, 9, 11]);
        await clients[1].close();
        await assert.rejects(clients[1].send("x"), {code: "ECLOSED"});
        await two.close();
        await redp2p.publisher.close(publisher.address);
        await publisher.close();
        assert.deepEqual(await index.list(), []);
        const endpoint = "127.0.0.1:" + index.port;
        assert((await redp2p.index.list()).includes(endpoint));
        assert((await redp2p.index.list(endpoint)).some(item =>
            item.id === id && !item.online && item.vip));
        assert((await redp2p.consumer.list()).includes(publisher.address));
        await redp2p.consumer.close(publisher.address);
        await redp2p.consumer.delete(publisher.address);
        await redp2p.publisher.delete(publisher.address);
        await redp2p.index.delete(endpoint, id);
        await assert.rejects(redp2p.consume({index: authority,
            id: "Missing", protocol}), {code: "NOT_FOUND"});
        await redp2p.index.close(endpoint);
        await index.close();
        await redp2p.index.delete(endpoint);
        await assert.rejects(redp2p.index.list(endpoint), {code: "NOT_FOUND"});
        assert.deepEqual(errors, []);
    } finally {
        await release(roles);
    }
}

/**
 * Exchange binary TCP traffic through two actual endpoint bridges.
 * @return Promise completed after traffic and cleanup checks.
 */
async function bridges(redp2p) {
    const roles = [];
    const service = createServer(socket => socket.pipe(socket));
    service.listen(0, "127.0.0.1");
    await once(service, "listening");
    let client;
    try {
        const index = await redp2p.index();
        roles.push(index);
        const authority = "localhost:" + index.port;
        const publisher = await redp2p.publish({
            index: authority, id: "bridgejs", tcp: service.address().port
        });
        roles.push(publisher);
        const consumer = await redp2p.consume({
            index: authority, id: "bridgejs", tcp: 0
        });
        roles.push(consumer);
        assert(consumer.port > 0);
        const payload = Buffer.from([0, 3, 4, 255, 0]);
        const received = [];
        client = createConnection(consumer.port, "127.0.0.1");
        client.setTimeout(12000, () => client.destroy(new Error("Timeout")));
        client.on("data", data => received.push(data));
        await once(client, "connect");
        const ended = once(client, "end");
        client.end(payload);
        await ended;
        assert.deepEqual(Buffer.concat(received), payload);
    } finally {
        if (client) client.destroy();
        try { await release(roles); }
        finally { await new Promise(resolve => service.close(resolve)); }
    }
}

/**
 * Verify ordinary assigned identities and exact JavaScript address reuse.
 * @return Promise completed after persistent management checks.
 */
async function ordinary(redp2p) {
    const roles = [];
    try {
        const index = await redp2p.index();
        roles.push(index);
        const authority = "localhost:" + index.port;
        const endpoint = "127.0.0.1:" + index.port;
        const first = await redp2p.publish({index: authority, protocol: "udp"});
        roles.push(first);
        assert.match(first.address, /^[a-z0-9]{8}@localhost:\d+$/);
        const [id, host] = first.address.split("@");
        await first.close();
        const resumed = await redp2p.publish({index: host, id, protocol: "udp"});
        roles.push(resumed);
        assert.equal(resumed.address, first.address);
        assert((await redp2p.index.list(endpoint)).some(item =>
            item.id === id && item.online && !item.vip));
        await redp2p.publisher.delete(first.address);
        await resumed.close();
        assert(!(await redp2p.publisher.list()).includes(first.address));
        await redp2p.index.delete(endpoint, id);
        await redp2p.index.delete(endpoint);
        await index.close();
    } finally {
        await release(roles);
    }
}

/**
 * Report each integration case independently.
 * @return Promise completed after the case passes.
 */
async function runCase(name, run) {
    try {
        await run();
        console.log("[PASS] JavaScript: " + name);
    } catch (error) {
        console.error("[FAIL] JavaScript: " + name);
        throw error;
    }
}

/**
 * Print bounded error text with readable module locations.
 * @return void.
 */
function reportFailure(error) {
    const stack = String(error?.stack || error)
        .replace(/data:text\/javascript;base64,[A-Za-z0-9+/=]+/g,
            "libredp2p.js");
    console.error(stack.split("\n").slice(0, 16)
        .map(line => line.slice(0, 240)).join("\n"));
    const native = error?.actual || error;
    if (typeof native?.status === "number")
        console.error("Native status: " + native.status + " (" +
            native.code + ")");
}

/**
 * Run deterministic checks and real integration with the selected binary.
 * @return Promise completed after native process cleanup.
 */
async function main() {
    await runCase("queue and option contract", pressure);
    const host = new Host(process.argv.slice(2));
    const watchdog = setTimeout(() => host.child.kill(), 180000);
    const redp2p = createRedp2p(host.invoke.bind(host));
    try {
        assert.match(await redp2p.version(), /^\d+\.\d+\.\d+/);
        await runCase("TCP direct channels", () => direct(redp2p, "tcp"));
        await runCase("UDP protected direct channels",
            () => direct(redp2p, "udp", "shared fixture"));
        await runCase("TCP endpoint bridges", () => bridges(redp2p));
        await runCase("persistent ordinary identities", () => ordinary(redp2p));
        console.log("JavaScript contract and native integration passed");
    } finally {
        try { await host.close(); }
        finally { clearTimeout(watchdog); }
    }
}

try {
    await main();
} catch (error) {
    reportFailure(error);
    process.exitCode = 1;
}
