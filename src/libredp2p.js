/**
 * libredp2p.js - Native JavaScript projection of REDP2P.
 * Summary: Manage direct channels and endpoint bridges through a host adapter.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

const statuses = new Map([
    [1, "NOT_FOUND"], [-1, "EINVAL"], [-2, "ENOMEM"], [-3, "EAUTH"],
    [-4, "EFULL"], [-5, "ETIMEOUT"], [-6, "ENET"], [-7, "EPROTO"],
    [-8, "EBUSY"], [-9, "ECLOSED"], [-10, "EEXIST"], [-11, "ECANCELED"],
    [-12, "EVERIFY"], [-13, "ETOOBIG"], [-14, "ESTORE"]
]);
const reasons = ["", "remoteClose", "localClose", "abort", "timeout",
    "transportFailure"];
const indexFields = {
    host: "listen_host", port: "listen_port", publicUrl: "public_url",
    password: "password", reservedSeats: "reserved_seats",
    maxPublications: "max_publications", maxPending: "max_pending",
    maxIdentities: "max_identities", identityTtlSeconds: "identity_ttl_seconds",
    identityTtlDisabled: "identity_ttl_disabled",
    maxRequestBytes: "max_request_bytes", leaseMs: "lease_ms",
    powEffort: "pow_effort", stunBindHost: "stun_bind_host",
    stunBindPort: "stun_bind_port", stunPublicHost: "stun_public_host",
    stunPublicPort: "stun_public_port", stunPowEffort: "stun_pow_effort",
    stunCredentialMs: "stun_credential_ms", trustedProxies: "trusted_proxies"
};
const peerFields = {
    index: "index", id: "id", bindHost: "bind_host", bindPort: "bind_port",
    maxQueuedBytes: "max_queued_bytes", connectTimeoutMs: "connect_timeout_ms",
    secret: "secret"
};
const callbackNames = ["onConnect", "onReceive", "onRemoteEof",
    "onDisconnect", "onError"];

/**
 * Construct a failure retaining the actual native status.
 * @return Error with stable code and numeric status.
 */
function failure(status, message) {
    const code = statuses.get(status) || "NATIVE_ERROR";
    const error = new Error(message || code);
    error.code = code;
    error.status = status;
    return error;
}

/**
 * Invoke the host without exposing transport details to applications.
 * @return Native result or null for an empty event queue.
 */
async function request(invoke, method, args) {
    const reply = await invoke(method, args);
    if (!reply || !Number.isInteger(reply.status))
        throw failure(-7, "Invalid native bridge response");
    if (method === "next" && reply.status === 1) return null;
    if (reply.status !== 0) throw failure(reply.status, reply.message);
    return reply.value;
}

/**
 * Copy a binary value or encode a UTF-8 string.
 * @return Independent Uint8Array.
 */
function bytes(value) {
    if (typeof value === "string") return new TextEncoder().encode(value);
    if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
    if (ArrayBuffer.isView(value))
        return new Uint8Array(value.buffer, value.byteOffset,
            value.byteLength).slice();
    throw new TypeError("Expected bytes or a UTF-8 string");
}

/**
 * Translate a transport name to the native mode.
 * @return Native mode; zero selects the advertised consumer mode.
 */
function mode(value, optional = false) {
    if (value === undefined && optional) return 0;
    if (value === "tcp") return 1;
    if (value === "udp") return 2;
    throw new TypeError("Expected tcp or udp");
}

/**
 * Translate TLS configuration into transportable native fields.
 * @return Plain configuration with copied byte arrays.
 */
function tlsOptions(tls) {
    const out = {};
    for (const key of Object.keys(tls)) {
        if (["certificate", "privateKey"].includes(key))
            out[key === "privateKey" ? "private_key" : key] =
                Array.from(bytes(tls[key]));
        else throw new TypeError("Unknown TLS option: " + key);
    }
    return out;
}

/**
 * Normalize the supported role options and keep callbacks in JavaScript.
 * @return Native role descriptor and application callbacks.
 */
function configuration(kind, input) {
    if (!input || typeof input !== "object" || Array.isArray(input))
        throw new TypeError("Expected an options object");
    const index = kind === "index";
    const publishing = kind === "publish";
    const bridge = !index && (input.tcp !== undefined ||
        input.udp !== undefined);
    if (bridge && input.tcp !== undefined && input.udp !== undefined)
        throw new TypeError("Choose one endpoint transport");
    const map = index ? indexFields : {
        ...peerFields,
        ...(publishing ? {password: "password", maxClients: "max_clients"} : {})
    };
    const callbacks = {};
    const config = {};
    for (const key of Object.keys(input)) {
        if (!index && key === "secret") {
            const secret = input[key];
            if (secret === undefined || secret === null) continue;
            if (typeof secret !== "string" || !secret.length ||
                secret.includes("\0") ||
                new TextEncoder().encode(secret).length > 1024)
                throw new TypeError("Invalid peer secret");
            config.secret = secret;
        } else if (Object.prototype.hasOwnProperty.call(map, key))
            config[map[key]] = input[key];
        else if (key === "tls" && index) config.tls = tlsOptions(input.tls);
        else if (key === "vips" && index)
            config.vips = input.vips.map(vip =>
                ({id: vip.id, pass: vip.password}));
        else if (callbackNames.includes(key)) {
            if (typeof input[key] !== "function")
                throw new TypeError("Expected callback: " + key);
            if (key !== "onError" && (index || bridge ||
                (publishing ? key !== "onConnect" : key === "onConnect")))
                throw new TypeError("Callback is not valid for this role: " + key);
            callbacks[key] = input[key];
        } else if (!index && key === "protocol" && !bridge) {
            config.protocol = mode(input.protocol, !publishing);
        } else if (bridge && ["tcp", "udp", "maxPeers",
            "idleTimeoutMs"].includes(key)) {
            continue;
        } else throw new TypeError("Unknown option: " + key);
    }
    if (index) return {role: 1, config, callbacks};
    if (!bridge) {
        config.protocol = mode(input.protocol, !publishing);
        return {role: publishing ? 2 : 3, config, callbacks};
    }
    const tcp = input.tcp !== undefined;
    const endpoint = tcp ? input.tcp : input.udp;
    const local = typeof endpoint === "number" ? {port: endpoint} : endpoint;
    if (!local || typeof local !== "object" ||
        !Number.isInteger(local.port) || local.port < 0 ||
        local.port > 65535 || (publishing && !local.port))
        throw new TypeError("Invalid local endpoint");
    for (const key of Object.keys(local))
        if (key !== "host" && key !== "port")
            throw new TypeError("Unknown endpoint option: " + key);
    config.protocol = tcp ? 1 : 2;
    const options = {
        [publishing ? "publisher" : "consumer"]: config,
        host: local.host,
        port: local.port,
        max_peers: input.maxPeers,
        idle_timeout_ms: input.idleTimeoutMs
    };
    return {role: 4, config: options, callbacks};
}

/**
 * Allow other host work while the native event queue is empty.
 * @return Promise resolved on the next event-pump interval.
 */
function idle() {
    return new Promise(resolve => setTimeout(resolve, 10));
}

/**
 * Own the scripting state of one direct channel.
 * @return Internal channel object.
 */
class Channel {

    /**
     * Establish an opaque public channel object and callback state.
     * @return void.
     */
    constructor(owner, id, callbacks = {}) {
        this.owner = owner;
        this.id = id;
        this.callbacks = {...callbacks};
        this.epoch = 0;
        this.wake = null;
        this.ended = false;
        this.closing = false;
        this.writeEnded = false;
        this.sending = null;
        this.closeTask = null;
        this.tail = Promise.resolve();
        this.terminal = new Promise(resolve => { this.resolveTerminal = resolve; });
        this.api = Object.freeze({
            protocol: owner.protocol === 1 ? "tcp" :
                owner.protocol === 2 ? "udp" : null,
            send: this.send.bind(this),
            shutdownWrite: this.shutdownWrite.bind(this),
            close: this.close.bind(this),
            onReceive: this.onReceive.bind(this),
            onRemoteEof: this.onRemoteEof.bind(this),
            onDisconnect: this.onDisconnect.bind(this)
        });
    }

    /**
     * Install or replace the channel's receive callback.
     * @return The channel.
     */
    onReceive(fn) {
        return this.callback("onReceive", fn);
    }

    /**
     * Install or replace the remote EOF callback.
     * @return The channel.
     */
    onRemoteEof(fn) {
        return this.callback("onRemoteEof", fn);
    }

    /**
     * Install or replace the final disconnect callback.
     * @return The channel.
     */
    onDisconnect(fn) {
        return this.callback("onDisconnect", fn);
    }

    /**
     * Register one application callback without exposing a native handle.
     * @return The channel.
     */
    callback(name, fn) {
        if (typeof fn !== "function") throw new TypeError("Expected callback");
        this.callbacks[name] = fn;
        return this.api;
    }

    /**
     * Reject new writes once either lifetime or write direction has ended.
     * @return void.
     */
    writable() {
        if (this.ended || this.closing || this.owner.closing || this.writeEnded)
            throw failure(-9);
    }

    /**
     * Wake a pending send when capacity or channel state changes.
     * @return void.
     */
    signal() {
        ++this.epoch;
        if (this.wake) {
            const wake = this.wake;
            this.wake = null;
            wake();
        }
    }

    /**
     * Wait for a newer capacity event without missing an early drain.
     * @return Promise resolved by drain or terminal state.
     */
    async waitDrain(epoch) {
        if (this.epoch === epoch && !this.ended && !this.closing &&
            !this.owner.closing)
            await new Promise(resolve => { this.wake = resolve; });
        if (this.ended || this.closing || this.owner.closing)
            throw failure(-9);
    }

    /**
     * Retry only TCP writes rejected before any bytes were accepted.
     * @return Promise resolved on native acceptance.
     */
    async write(data) {
        for (;;) {
            if (this.ended || this.closing || this.owner.closing)
                throw failure(-9);
            const epoch = this.epoch;
            try {
                await this.owner.call("send", {client: this.id, data});
                return;
            } catch (error) {
                if (error.status !== -8 || this.owner.protocol !== 1)
                    throw error;
                await this.waitDrain(epoch);
            }
        }
    }

    /**
     * Copy and send one write without exposing the native drain mechanism.
     * @return Promise resolved on acceptance, not delivery.
     */
    async send(value) {
        this.writable();
        if (this.sending) throw failure(-8, "A write is already pending");
        const data = bytes(value);
        if (data.length > this.owner.limit ||
            (this.owner.protocol === 2 && data.length > 65000))
            throw failure(-13);
        this.sending = this.write(Array.from(data));
        try { await this.sending; }
        finally { this.sending = null; }
    }

    /**
     * Finish TCP output after any pending accepted write.
     * @return Promise resolved when write shutdown is requested.
     */
    async shutdownWrite() {
        this.writable();
        if (this.owner.protocol !== 1) throw failure(-1);
        this.writeEnded = true;
        try {
            if (this.sending) await this.sending;
            if (this.ended || this.closing || this.owner.closing)
                throw failure(-9);
            await this.owner.call("shutdownWrite", {client: this.id});
        } catch (error) {
            if (!this.ended && !this.closing) this.writeEnded = false;
            throw error;
        }
    }

    /**
     * End a client independently or release the owned consumer.
     * @return Promise resolved when native closure completes.
     */
    close() {
        if (!this.id) return this.owner.close();
        if (this.closeTask) return this.closeTask;
        this.closing = true;
        this.signal();
        this.closeTask = this.closeClient();
        return this.closeTask;
    }

    /**
     * Request client closure and await its final native notification.
     * @return Promise resolved on terminal notification.
     */
    async closeClient() {
        if (this.ended) return;
        if (!this.owner.closing) {
            try { await this.owner.call("closeClient", {client: this.id}); }
            catch (error) {
                if (error.status !== -9) {
                    this.owner.fail(error);
                    throw error;
                }
            }
        }
        await this.terminal;
    }

    /**
     * Mark terminal state before scheduling the final user callback.
     * @return void.
     */
    end(reason) {
        if (this.ended) return;
        this.ended = true;
        this.signal();
        this.resolveTerminal();
        this.owner.enqueue(this, "onDisconnect", [reason], 0, true);
    }
}

/**
 * Own one native role, event pump and application callback queues.
 * @return Internal session object.
 */
class Session {

    /**
     * Construct a scripting role with its native readiness metadata.
     * @return void.
     */
    constructor(invoke, native, spec) {
        this.invoke = invoke;
        this.handle = native.handle;
        this.protocol = native.protocol || 0;
        this.callbacks = spec.callbacks;
        const config = spec.config;
        this.limit = config.max_queued_bytes || 1048576;
        this.role = spec.role;
        this.clients = new Map();
        this.chain = Promise.resolve();
        this.closing = false;
        this.error = null;
        this.count = 0;
        this.size = 0;
        this.closed = new Promise((resolve, reject) => {
            this.resolveClosed = resolve;
            this.rejectClosed = reject;
        });
        this.closed.catch(() => {});
        if (spec.role === 3) {
            const channel = new Channel(this, 0, spec.callbacks);
            this.clients.set(0, channel);
            this.api = channel.api;
        } else {
            const api = {close: this.close.bind(this)};
            if (spec.role === 1 || spec.role === 4) api.port = native.port;
            if (native.address !== undefined) api.address = native.address;
            if (spec.role === 1) api.list = this.list.bind(this);
            this.api = Object.freeze(api);
        }
    }

    /**
     * Serialize calls made against the same native session.
     * @return Host result promise.
     */
    call(method, args = {}) {
        const result = this.chain.then(() =>
            request(this.invoke, method, {...args, handle: this.handle}));
        this.chain = result.catch(() => {});
        return result;
    }

    /**
     * Return the current index publication snapshot.
     * @return Promise resolving to publication IDs.
     */
    async list() {
        if (this.closing) throw failure(-9);
        return this.call("list");
    }

    /**
     * Report native or application callback failures.
     * @return void.
     */
    report(error) {
        if (this.callbacks.onError) {
            Promise.resolve().then(() => this.callbacks.onError(error))
                .catch(() => {});
        }
    }

    /**
     * Record a terminal adapter failure and request resource release.
     * @return void.
     */
    fail(error) {
        if (!this.error) {
            this.error = error;
            this.report(error);
        }
        this.close();
    }

    /**
     * Schedule ordered callbacks with bounded pending event storage.
     * @return void.
     */
    enqueue(channel, name, args, size, final = false) {
        if (!final && (this.closing || channel.closing)) return;
        if (this.count >= 1024 || size > 4194304 - this.size) {
            this.fail(failure(-4, "JavaScript event capacity exhausted"));
            return;
        }
        ++this.count;
        this.size += size;
        channel.tail = channel.tail.then(async () => {
            if (!final && (this.closing || channel.closing)) return;
            const fn = name === "onConnect" ?
                this.callbacks.onConnect : channel.callbacks[name];
            if (fn) await fn(...args);
        }).catch(error => {
            this.report(error);
            if (!final) channel.close().catch(err => this.fail(err));
        }).finally(() => {
            --this.count;
            this.size -= size;
        });
    }

    /**
     * Deliver native events in order while servicing internal drain signals.
     * @return void.
     */
    dispatch(event) {
        if (!event || !Number.isInteger(event.type) ||
            !Number.isInteger(event.client))
            throw failure(-7, "Invalid native event");
        if (event.type === 6) {
            this.report(failure(event.status, event.message));
            return;
        }
        if (event.type === 1) {
            if (this.role !== 2 || !event.client ||
                this.clients.has(event.client))
                throw failure(-7, "Invalid native client");
            const channel = new Channel(this, event.client);
            this.clients.set(event.client, channel);
            this.enqueue(channel, "onConnect", [channel.api], 0);
            return;
        }
        const channel = this.clients.get(event.client);
        if (!channel) throw failure(-7, "Unknown native client");
        if (event.type === 2) {
            if (!Array.isArray(event.data) ||
                event.data.some(n => !Number.isInteger(n) || n < 0 || n > 255))
                throw failure(-7, "Invalid native payload");
            const data = Uint8Array.from(event.data);
            this.enqueue(channel, "onReceive", [data], data.length);
        } else if (event.type === 3) channel.signal();
        else if (event.type === 4)
            this.enqueue(channel, "onRemoteEof", [], 0);
        else if (event.type === 5) {
            channel.end(reasons[event.status] || "transportFailure");
            this.clients.delete(event.client);
        } else throw failure(-7, "Unknown native event");
    }

    /**
     * Consume native events until the host requests shutdown.
     * @return Promise completed after native release.
     */
    async pump() {
        try {
            while (!this.closing) {
                const event = await this.call("next");
                if (event === null) await idle();
                else this.dispatch(event);
            }
        } catch (error) {
            this.fail(error);
        }
        await this.finish();
    }

    /**
     * Request shutdown and wake writes waiting on native capacity.
     * @return Promise resolved after native role and adapter release.
     */
    close() {
        this.closing = true;
        for (const channel of this.clients.values()) channel.signal();
        return this.closed;
    }

    /**
     * Join the native role, collect final events and free the adapter.
     * @return Promise completed after cleanup.
     */
    async finish() {
        try {
            await this.call("stop");
            if (!this.error) {
                for (;;) {
                    const event = await this.call("next");
                    if (event === null) break;
                    this.dispatch(event);
                }
            }
        } catch (error) {
            this.fail(error);
        }
        try { await this.call("release"); }
        catch (error) { this.fail(error); }
        for (const channel of this.clients.values())
            channel.end(this.error ? "transportFailure" : "localClose");
        this.clients.clear();
        if (this.error) this.rejectClosed(this.error);
        else this.resolveClosed();
    }
}

/**
 * Open a role and begin delivering buffered native events.
 * @return Promise resolving to the public role object.
 */
async function open(invoke, kind, options) {
    const spec = configuration(kind, options);
    const result = await request(invoke, "open",
        {role: spec.role, options: spec.config});
    if (!result || typeof result.handle !== "string" || !result.handle)
        throw failure(-7, "Invalid native session");
    if ((kind === "publish") &&
        (typeof result.address !== "string" || !result.address.includes("@"))) {
        await request(invoke, "release", {handle: result.handle});
        throw failure(-7, "Invalid native publisher address");
    }
    const session = new Session(invoke, result, spec);
    session.pump();
    return session.api;
}

/**
 * Validate an explicit local management target before passing it to C.
 * @return Nonempty address or endpoint.
 */
function target(value) {
    if (typeof value !== "string" || !value || value.includes("\0"))
        throw new TypeError("Expected a local target");
    return value;
}

/**
 * Build a role management namespace backed by handle-independent C calls.
 * @return Frozen local administration operations.
 */
function management(invoke, role) {
    return Object.freeze({

        /**
         * List local contracts or running indexes.
         * @return Promise resolving to a snapshot.
         */
        list(endpoint) {
            if (role !== "index" && endpoint !== undefined)
                throw new TypeError("Unexpected endpoint");
            const args = {role};
            if (endpoint !== undefined) args.endpoint = target(endpoint);
            return request(invoke, "localList", args);
        },

        /**
         * Close matching local runtimes while preserving persistent state.
         * @return Promise resolved after orderly shutdown.
         */
        close(address) {
            return request(invoke, "localClose", {role,
                target: target(address)});
        },

        /**
         * Delete the selected role contract or complete index instance.
         * @return Promise resolved after coordinated deletion.
         */
        delete(address, id) {
            if (id !== undefined && role !== "index")
                throw new TypeError("Unexpected publisher ID");
            const args = {role, target: target(address)};
            if (id !== undefined) args.id = target(id);
            return request(invoke, "localDelete", args);
        }
    });
}

/**
 * Bind the public JavaScript interface to an explicit native host adapter.
 * @param invoke Host request function receiving operation and arguments.
 * @return REDP2P operations independent of the host runtime.
 */
export function createRedp2p(invoke) {
    if (typeof invoke !== "function")
        throw new TypeError("Expected native adapter");

    /**
     * Start an index with optional configuration.
     * @return Promise resolving to the index.
     */
    const index = (options = {}) => open(invoke, "index", options);
    Object.assign(index, management(invoke, "index"));
    Object.freeze(index);
    return Object.freeze({
        index,
        publisher: management(invoke, "publisher"),
        consumer: management(invoke, "consumer"),

        /**
         * Publish direct channels or an existing local endpoint.
         * @return Promise resolving to the publisher.
         */
        publish(options) {
            return open(invoke, "publish", options);
        },

        /**
         * Establish a direct channel or bind a local consumer endpoint.
         * @return Promise resolving to the consumer.
         */
        consume(options) {
            return open(invoke, "consume", options);
        },

        /**
         * Read the native build version.
         * @return Promise resolving to the semantic version.
         */
        version() {
            return request(invoke, "version", {});
        }
    });
}

export default createRedp2p;
