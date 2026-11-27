#include "native.h"
#include <stdio.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        abort(); \
    } \
} while (0)

static void evaluate(JSContext *ctx, const char *source) {
    JSValue result = JS_Eval(ctx, source, strlen(source), "<quic-runtime-classes>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(result)) TJS_DumpException(ctx);
    CHECK(!JS_IsException(result));
    JS_FreeValue(ctx, result);
}

static void install(JSContext *ctx) {
    JSValue ns = JS_NewObject(ctx);
    CHECK(!JS_IsException(ns));
    qc_ns_init(ctx, ns);
    CHECK(!JS_HasException(ctx));
    JSValue global = JS_GetGlobalObject(ctx);
    CHECK(JS_SetPropertyStr(ctx, global, "quic", ns) >= 0);
    JS_FreeValue(ctx, global);
}

static void reserve_classes(JSContext *ctx, unsigned count) {
    const JSClassDef definition = { .class_name = "Unrelated" };
    for (unsigned index = 0; index < count; index++) {
        JSClassID id = 0;
        CHECK(JS_NewClassID(JS_GetRuntime(ctx), &id) != JS_INVALID_CLASS_ID);
        CHECK(!JS_IsRegisteredClass(JS_GetRuntime(ctx), id));
        CHECK(JS_NewClass(JS_GetRuntime(ctx), id, &definition) == 0);
    }
}

typedef struct {
    JSClassID connection;
    JSClassID socket;
} ObjectClassIDs;

static ObjectClassIDs exercise(JSContext *ctx) {
    evaluate(ctx,
        "globalThis.socket = new quic.Socket({host:'127.0.0.1',port:0,verifyPeer:false});"
        "globalThis.connection = socket.connect('127.0.0.1',9);"
        "if (!(socket.localAddress.port > 0)) throw new Error('missing address');"
        "if (Object.getPrototypeOf(socket) !== quic.Socket.prototype)"
        "throw new Error('wrong realm prototype');"
        "if (!(connection.openStream() >= 0)) throw new Error('missing stream');");
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue connection = JS_GetPropertyStr(ctx, global, "connection");
    JSValue socket = JS_GetPropertyStr(ctx, global, "socket");
    ObjectClassIDs ids = {
        .connection = JS_GetClassID(connection),
        .socket = JS_GetClassID(socket),
    };
    CHECK(ids.connection != JS_INVALID_CLASS_ID);
    CHECK(ids.socket != JS_INVALID_CLASS_ID);
    CHECK(ids.connection != ids.socket);
    CHECK(JS_IsRegisteredClass(JS_GetRuntime(ctx), ids.connection));
    CHECK(JS_IsRegisteredClass(JS_GetRuntime(ctx), ids.socket));
    CHECK(qc_conn_from_js(ctx, connection));
    CHECK(qc_get_native(ctx, connection));
    CHECK(!qc_conn_from_js(ctx, socket));
    JS_FreeValue(ctx, socket);
    JS_FreeValue(ctx, connection);
    JS_FreeValue(ctx, global);
    return ids;
}

static void check_interleaved_runtimes(int reverse) {
    TJSRuntime *first = TJS_NewRuntime();
    TJSRuntime *second = TJS_NewRuntime();
    CHECK(first && second);
    TJSRuntime *survivor = reverse ? second : first;
    TJSRuntime *other_runtime = reverse ? first : second;
    JSContext *a = TJS_GetMainContext(survivor);
    JSContext *b = TJS_GetMainContext(other_runtime);
    JSRuntime *ar = JS_GetRuntime(a);
    JSRuntime *br = JS_GetRuntime(b);
    reserve_classes(a, 3);
    install(a);
    ObjectClassIDs a_ids = exercise(a);
    CHECK(!JS_IsRegisteredClass(br, a_ids.connection));
    CHECK(!JS_IsRegisteredClass(br, a_ids.socket));
    reserve_classes(b, 7);
    install(b);
    ObjectClassIDs b_ids = exercise(b);
    CHECK(a_ids.connection == b_ids.connection);
    CHECK(a_ids.socket == b_ids.socket);
    reserve_classes(a, 3);
    reserve_classes(b, 5);
    install(a);
    evaluate(a,
        "if (!(connection.openStream() >= 0)) throw new Error('reinit changed IDs');"
        "(() => { const orphan = new quic.Socket({verifyPeer:false});"
        "orphan.onerror = () => orphan; })();");
    JS_RunGC(ar);

    App *realm = TJS_NewApp(survivor);
    CHECK(realm);
    JSContext *other = TJS_GetJSContext(realm);
    JS_AddIntrinsicBaseObjects(other);
    JS_AddIntrinsicEval(other);
    JS_AddIntrinsicTypedArrays(other);
    install(other);
    ObjectClassIDs realm_ids = exercise(other);
    CHECK(realm_ids.connection == a_ids.connection);
    CHECK(realm_ids.socket == a_ids.socket);
    evaluate(other, "socket.close(); socket.close(); connection = null; socket = null;");
    JS_RunGC(ar);

    TJS_FreeRuntime(other_runtime);
    evaluate(a,
        "if (!(connection.openStream() >= 0)) throw new Error('other runtime changed IDs');"
        "socket.close(); socket.close();"
        "if (connection.peerAddress !== null) throw new Error('stale connection');"
        "connection = null; socket = null;");
    JS_RunGC(ar);
    TJS_FreeRuntime(survivor);
}

enum { CONCURRENT_RUNTIME_COUNT = 6 };

static uv_barrier_t runtime_init_barrier;

static void initialize_runtime_concurrently(void *userdata) {
    (void)userdata;
    TJSRuntime *runtime = TJS_NewRuntime();
    CHECK(runtime);
    JSContext *ctx = TJS_GetMainContext(runtime);
    CHECK(ctx);
    uv_barrier_wait(&runtime_init_barrier);
    install(ctx);
    exercise(ctx);
    evaluate(ctx, "socket.close(); socket.close(); socket = null;");
    JS_RunGC(JS_GetRuntime(ctx));
    TJS_FreeRuntime(runtime);
}

static void check_concurrent_initialization(void) {
    uv_thread_t threads[CONCURRENT_RUNTIME_COUNT];
    CHECK(uv_barrier_init(&runtime_init_barrier, CONCURRENT_RUNTIME_COUNT + 1) == 0);
    for (unsigned index = 0; index < CONCURRENT_RUNTIME_COUNT; index++)
        CHECK(uv_thread_create(&threads[index], initialize_runtime_concurrently, NULL) == 0);
    uv_barrier_wait(&runtime_init_barrier);
    for (unsigned index = 0; index < CONCURRENT_RUNTIME_COUNT; index++)
        CHECK(uv_thread_join(&threads[index]) == 0);
    uv_barrier_destroy(&runtime_init_barrier);
}

int main(void) {
    check_interleaved_runtimes(0);
    check_interleaved_runtimes(1);
    check_concurrent_initialization();
    return 0;
}
