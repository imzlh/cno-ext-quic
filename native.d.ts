/**
 * QUIC extension for cno/circu.js
 * QUIC transport via quicly + picotls (OpenSSL crypto backend).
 * UDP socket and timer management are handled at C level (libuv).
 */
declare namespace CModuleExternalQuic {

    type Callback<T extends unknown[]> =
        | ((...args: T) => void)
        | [(...args: T) => void, unknown];

    /* ── Transport parameters ────────────────────────────────────── */
    interface TransportParams {
        /** Max concurrent bidi streams peer can open. Default 100. */
        maxStreamsBidi?: number;
        /** Max concurrent uni streams peer can open. Default 100. */
        maxStreamsUni?: number;
        /** Per-stream receive window (bytes). Uses backend defaults when omitted. */
        maxStreamData?: number;
        /** Connection-level receive window (bytes). Default 16MB. */
        maxData?: number;
        /** Idle timeout in ms. Default 30000. */
        idleTimeoutMs?: number;
        /** Initial RTT estimate in ms. Default 66. */
        initialRttMs?: number;
        /** Congestion control algorithm. Default "reno". */
        cc?: "reno" | "cubic" | "pico";
    }

    /* ── QuicSocket options ──────────────────────────────────────── */
    interface SocketOptions {
        /** Local bind host. Servers default to "0.0.0.0"; clients use the peer's address family. */
        host?: string;
        /** Local bind port. Defaults to 4433 for servers, 0 for clients. */
        port?: number;
        /** PEM certificate chain string. */
        cert?: string;
        /** PEM private key string. */
        key?: string;
        /** Whether to act as server (bind + accept). Default false. */
        isServer?: boolean;
        /** ALPN protocols in preference order. Takes precedence over alpn. */
        alpnProtocols?: string[];
        /** Single ALPN protocol, used when alpnProtocols is omitted. */
        alpn?: string;
        /** QUIC transport parameters. */
        transport?: TransportParams;
        /**
         * Verify the peer's certificate chain and hostname. Default **true**
         * (clients only; server sockets never verify — no client-cert support).
         * Handshake signatures are still checked when false.
         *
         * The store comes from OpenSSL's compile-time default paths, which are
         * **empty on Windows**, so callers must supply `caCerts` there or every
         * handshake fails closed with UNKNOWN_CA. Use
         * `cno/src/utils/ca-certs.ts` (`systemCaCerts`/`withSystemCaCerts`) to
         * read the OS trust store rather than relying on the defaults.
         */
        verifyPeer?: boolean;
        /** Extra PEM roots added to the store on top of the default paths. */
        caCerts?: string[];
    }

    /* ── Stats ───────────────────────────────────────────────────── */
    interface Stats {
        rttMin: number; /* ms */
        rttLatest: number; /* ms */
        rttSmoothed: number; /* ms */
        pktSent: number;
        pktLost: number;
        pktReceived: number;
        bytesSent: number;
        bytesReceived: number;
        cwnd: number; /* bytes */
    }

    interface Address {
        ip: string;
        port: number;
    }

    /* ── QuicConnection ──────────────────────────────────────────── */
    class Connection {
        /** Not directly constructable — obtained from QuicSocket */
        private constructor();

        readonly peerAddress: Address | null;
        readonly protocol: string | undefined;
        readonly serverName: string | undefined;

        /**
         * Open a new stream.
         * @param bidirectional default true
         * @returns stream id
         */
        openStream(bidirectional?: boolean): number;

        /**
         * Write data to a stream.
         * @param fin  if true, send FIN after this data
         */
        sendStream(streamId: number, data: Uint8Array | ArrayBuffer, fin?: boolean): void;

        /** Send RESET_STREAM (abort send side). */
        resetStream(streamId: number, errorCode?: number): void;

        /** Send STOP_SENDING (request peer abort their send side). */
        stopSending(streamId: number, errorCode?: number): void;

        /** Send a QUIC unreliable datagram. */
        sendDatagram(data: Uint8Array | ArrayBuffer): void;

        /** Initiate graceful close (CONNECTION_CLOSE frame). */
        close(errorCode?: number, reason?: string): void;

        /** Return current connection statistics. */
        getStats(): Stats;

        /* ── Callbacks ───────────────────────────────────────────── */

        /** New stream opened by peer. args: (streamId, bidirectional) */
        onstream: Callback<[streamId: number, bidirectional: boolean]> | null;

        /** Data received on a stream. args: (streamId, chunk, fin) */
        ondata: Callback<[streamId: number, chunk: Uint8Array, fin: boolean]> | null;

        /** Peer reset a stream (RESET_STREAM). args: (streamId, errorCode) */
        onstreamreset: Callback<[streamId: number, errorCode: number]> | null;

        /** Peer stopped a send stream (STOP_SENDING). args: (streamId, errorCode) */
        onstreamstop: Callback<[streamId: number, errorCode: number]> | null;

        /** Unreliable datagram received. args: (chunk) */
        ondatagram: Callback<[chunk: Uint8Array]> | null;

        /** Handshake completed and connection is ready. args: () */
        onconnected: Callback<[]> | null;

        /** Connection closed by peer. args: (errorCode, reason) */
        onclose: Callback<[errorCode: number, reason: string]> | null;

        /** Internal error. args: (msg) */
        onerror: Callback<[msg: string]> | null;
    }

    /* ── QuicSocket ──────────────────────────────────────────────── */
    class Socket {
        /**
         * Create a QUIC endpoint.
         * Binds the UDP socket immediately in server mode or when host is set.
         * The libuv loop is obtained automatically from the runtime.
         *
         * @example
         * import { Socket } from "npm:@cnojs/quic"
         *
         * // Server — cert and key are PEM strings
         * const cert = await Deno.readTextFile("./cert.pem");
         * const key  = await Deno.readTextFile("./key.pem");
         * const sock = new Socket({ isServer: true, port: 4433, cert, key });
         * sock.onconnection = conn => { conn.ondata = (id, chunk, fin) => { ... }; };
         *
         * // Client
         * const sock = new Socket();
         * const conn = sock.connect("example.com", 4433);
         * conn.onconnected = () => { const id = conn.openStream(); ... };
         */
        constructor(opts?: SocketOptions);

        readonly localAddress: Address | null;

        /**
         * Initiate a client connection to a remote host.
         * Returns the QuicConnection immediately (handshake runs async).
         * Listen to onconnected before sending data.
         */
        connect(host: string, port?: number, serverName?: string): Connection;

        /** Stop UDP/timer handles (idempotent). */
        close(): void;

        /** New inbound connection (server mode). args: (conn) */
        onconnection: Callback<[conn: Connection]> | null;

        /** Socket-level error. args: (msg) */
        onerror: Callback<[msg: string]> | null;
    }

    /* ── Constants ───────────────────────────────────────────────── */
    const constants: {
        readonly ERROR_PACKET_IGNORED: number;
        readonly ERROR_FREE_CONNECTION: number;
        readonly TRANSPORT_ERROR_NO_ERROR: number;
        readonly TRANSPORT_ERROR_INTERNAL_ERROR: number;
        readonly TRANSPORT_ERROR_FLOW_CONTROL_ERROR: number;
        readonly TRANSPORT_ERROR_STREAM_LIMIT_ERROR: number;
        readonly TRANSPORT_ERROR_STREAM_STATE_ERROR: number;
        readonly TRANSPORT_ERROR_FINAL_SIZE_ERROR: number;
        readonly TRANSPORT_ERROR_PROTOCOL_VIOLATION: number;
        readonly TRANSPORT_ERROR_APPLICATION_ERROR: number;
    };

    export { Socket, Connection, constants };
    export type { SocketOptions, TransportParams, Stats, Callback };
}
