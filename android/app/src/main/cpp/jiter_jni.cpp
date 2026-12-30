#include <jni.h>

#include <algorithm>

#include <cstdint>
#include <memory>
#include <vector>

#include "jiter_packet.h"
#include "jiter_ttl65.h"
#include "jiter_packet_pool.hpp"
#include "jiter_scheduler.hpp"

#if JITER_HAS_RUST_MATH
#include "jiter_math_ffi.h"
#endif

namespace {

constexpr jint kCapCPacketEngine = 1 << 0;
constexpr jint kCapCppMemoryScheduler = 1 << 1;
constexpr jint kCapRustMathEngine = 1 << 2;

struct NativeSessionContext {
    jiter::PacketPool pool{1024};
    jiter::TrafficScheduler scheduler{pool, 128, 384, 256};
#if JITER_HAS_RUST_MATH
    JiterEngineHandle* rust_engine = nullptr;
#endif

    NativeSessionContext() {
#if JITER_HAS_RUST_MATH
        rust_engine = jiter_engine_create();
#endif
    }

    ~NativeSessionContext() {
        scheduler.clear();
#if JITER_HAS_RUST_MATH
        if (rust_engine != nullptr) {
            jiter_engine_destroy(rust_engine);
            rust_engine = nullptr;
        }
#endif
    }
};

NativeSessionContext* from_handle(jlong ptr) {
    if (ptr == 0) {
        return nullptr;
    }
    return reinterpret_cast<NativeSessionContext*>(static_cast<uintptr_t>(ptr));
}

} // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeCapabilities(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    jint caps = kCapCPacketEngine | kCapCppMemoryScheduler;
#if JITER_HAS_RUST_MATH
    if (jiter_engine_abi_version() == JITER_ENGINE_ABI_VERSION) {
        caps |= kCapRustMathEngine;
    }
#endif
    return caps;
}

JNIEXPORT jlong JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeCreateSession(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    auto* ctx = new (std::nothrow) NativeSessionContext();
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(ctx));
}

JNIEXPORT void JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeDestroySession(
    JNIEnv* env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    auto* ctx = from_handle(handle);
    delete ctx;
}

JNIEXPORT void JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeResetSession(
    JNIEnv* env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr) return;
    ctx->scheduler.clear();
#if JITER_HAS_RUST_MATH
    if (ctx->rust_engine != nullptr) {
        jiter_engine_reset(ctx->rust_engine);
    }
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeResetBaseline(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jdouble new_min_rtt_ms
) {
    (void)env;
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr) return;
#if JITER_HAS_RUST_MATH
    if (ctx->rust_engine != nullptr) {
        jiter_engine_reset_baseline(ctx->rust_engine, static_cast<double>(new_min_rtt_ms));
    }
#else
    (void)new_min_rtt_ms;
#endif
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeSubmitRtt(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jdouble rtt_ms,
    jlong timestamp_ms
) {
    (void)env;
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr) return JNI_FALSE;
#if JITER_HAS_RUST_MATH
    if (ctx->rust_engine == nullptr) return JNI_FALSE;
    return jiter_engine_submit_rtt(
        ctx->rust_engine,
        static_cast<double>(rtt_ms),
        static_cast<int64_t>(timestamp_ms)
    ) != 0 ? JNI_TRUE : JNI_FALSE;
#else
    (void)rtt_ms;
    (void)timestamp_ms;
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeStepMath(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong now_ms,
    jint profile_id,
    jdouble loss_pct,
    jdouble bandwidth_mbps,
    jboolean has_alt_route,
    jdouble alt_srtt_ms,
    jdouble alt_jitter_ms,
    jdouble alt_loss_pct,
    jdouble alt_bloat_ms,
    jdoubleArray out_doubles,
    jintArray out_ints
) {
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr || out_doubles == nullptr || out_ints == nullptr) {
        return JNI_FALSE;
    }
    if (env->GetArrayLength(out_doubles) < 7 || env->GetArrayLength(out_ints) < 6) {
        return JNI_FALSE;
    }

#if JITER_HAS_RUST_MATH
    if (ctx->rust_engine == nullptr) {
        return JNI_FALSE;
    }

    JiterStepInput input{};
    input.now_ms = static_cast<int64_t>(now_ms);
    input.profile_id = static_cast<uint32_t>(profile_id);
    input.loss_pct = static_cast<double>(loss_pct);
    input.bandwidth_mbps = static_cast<double>(bandwidth_mbps);
    input.has_alt_route = has_alt_route == JNI_TRUE ? 1u : 0u;
    input.alt_srtt_ms = static_cast<double>(alt_srtt_ms);
    input.alt_jitter_ms = static_cast<double>(alt_jitter_ms);
    input.alt_loss_pct = static_cast<double>(alt_loss_pct);
    input.alt_bloat_ms = static_cast<double>(alt_bloat_ms);

    JiterStepOutput output{};
    if (jiter_engine_step(ctx->rust_engine, &input, &output) == 0) {
        return JNI_FALSE;
    }

    // Automatically synchronize C++ TrafficScheduler pacer with Rust controller output!
    const double link_hint = (bandwidth_mbps > 0.5) ? static_cast<double>(bandwidth_mbps) : 25.0;
    ctx->scheduler.configure_pacer(output.bg_pacer_ratio, link_hint);

    jdouble dvals[7] = {
        output.quality_score,
        output.srtt_ms,
        output.jitter_ms,
        output.bufferbloat_ms,
        output.rto_ms,
        output.bg_pacer_ratio,
        output.confidence,
    };
    jint ivals[6] = {
        static_cast<jint>(output.has_score),
        static_cast<jint>(output.quality_state),
        static_cast<jint>(output.fec_mode),
        static_cast<jint>(output.selected_route),
        static_cast<jint>(output.reason_flags),
        static_cast<jint>(output.abi_version),
    };
    env->SetDoubleArrayRegion(out_doubles, 0, 7, dvals);
    env->SetIntArrayRegion(out_ints, 0, 6, ivals);
    return JNI_TRUE;
#else
    (void)now_ms;
    (void)profile_id;
    (void)loss_pct;
    (void)bandwidth_mbps;
    (void)has_alt_route;
    (void)alt_srtt_ms;
    (void)alt_jitter_ms;
    (void)alt_loss_pct;
    (void)alt_bloat_ms;
    return JNI_FALSE;
#endif
}


JNIEXPORT jlong JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeCreatePhysicalRouteSelector(
    JNIEnv* env, jobject thiz
) {
    (void)env; (void)thiz;
#if JITER_HAS_RUST_MATH
    if (jiter_route_selector_abi_version() != JITER_ROUTE_SELECTOR_ABI_VERSION) return 0;
    auto* handle = jiter_route_selector_create();
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(handle));
#else
    return 0;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeDestroyPhysicalRouteSelector(
    JNIEnv* env, jobject thiz, jlong handle
) {
    (void)env; (void)thiz;
#if JITER_HAS_RUST_MATH
    if (handle != 0) {
        auto* selector = reinterpret_cast<JiterRouteSelectorHandle*>(static_cast<uintptr_t>(handle));
        jiter_route_selector_destroy(selector);
    }
#else
    (void)handle;
#endif
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeSelectPhysicalRoutes(
    JNIEnv* env, jobject thiz, jlong handle,
    jlongArray route_ids, jintArray flags, jdoubleArray metrics,
    jintArray sample_counts, jlongArray last_probe_ms,
    jint profile_id, jlong now_ms, jlong max_metric_age_ms,
    jlongArray out_longs, jdoubleArray out_doubles
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    if (handle == 0 || route_ids == nullptr || flags == nullptr || metrics == nullptr ||
        sample_counts == nullptr || last_probe_ms == nullptr || out_longs == nullptr ||
        out_doubles == nullptr) return JNI_FALSE;

    const jsize count = env->GetArrayLength(route_ids);
    if (count < 0 || count > 32 ||
        env->GetArrayLength(flags) != count ||
        env->GetArrayLength(metrics) != count * 6 ||
        env->GetArrayLength(sample_counts) != count ||
        env->GetArrayLength(last_probe_ms) != count ||
        env->GetArrayLength(out_longs) < 6 ||
        env->GetArrayLength(out_doubles) < 3) return JNI_FALSE;

    std::vector<jlong> ids(static_cast<size_t>(count));
    std::vector<jint> route_flags(static_cast<size_t>(count));
    std::vector<jdouble> metric_values(static_cast<size_t>(count) * 6);
    std::vector<jint> samples(static_cast<size_t>(count));
    std::vector<jlong> timestamps(static_cast<size_t>(count));
    if (count > 0) {
        env->GetLongArrayRegion(route_ids, 0, count, ids.data());
        env->GetIntArrayRegion(flags, 0, count, route_flags.data());
        env->GetDoubleArrayRegion(metrics, 0, count * 6, metric_values.data());
        env->GetIntArrayRegion(sample_counts, 0, count, samples.data());
        env->GetLongArrayRegion(last_probe_ms, 0, count, timestamps.data());
        if (env->ExceptionCheck()) return JNI_FALSE;
    }

    std::vector<JiterPhysicalRouteInput> inputs(static_cast<size_t>(count));
    for (jsize i = 0; i < count; ++i) {
        const jint f = route_flags[static_cast<size_t>(i)];
        const size_t m = static_cast<size_t>(i) * 6;
        auto& item = inputs[static_cast<size_t>(i)];
        item.route_id = static_cast<uint64_t>(ids[static_cast<size_t>(i)]);
        item.available = (f & (1 << 0)) ? 1u : 0u;
        item.validated = (f & (1 << 1)) ? 1u : 0u;
        item.is_vpn = (f & (1 << 2)) ? 1u : 0u;
        item.has_packet_loss = (f & (1 << 3)) ? 1u : 0u;
        item.has_bufferbloat = (f & (1 << 4)) ? 1u : 0u;
        item.has_bandwidth = (f & (1 << 5)) ? 1u : 0u;
        item.packet_loss_pct = metric_values[m + 0];
        item.bufferbloat_ms = metric_values[m + 1];
        item.bandwidth_mbps = metric_values[m + 2];
        item.srtt_ms = metric_values[m + 3];
        item.jitter_ms = metric_values[m + 4];
        item.probe_failure_pct = metric_values[m + 5];
        item.sample_count = static_cast<uint32_t>(std::max(0, samples[static_cast<size_t>(i)]));
        item.last_probe_ms = static_cast<int64_t>(timestamps[static_cast<size_t>(i)]);
    }

    auto* selector = reinterpret_cast<JiterRouteSelectorHandle*>(static_cast<uintptr_t>(handle));
    JiterPhysicalRouteOutput output{};
    if (jiter_route_selector_select(selector, inputs.data(), inputs.size(),
            static_cast<uint32_t>(profile_id), static_cast<int64_t>(now_ms),
            static_cast<int64_t>(max_metric_age_ms), &output) == 0) return JNI_FALSE;

    const jlong out_l[6] = {
        static_cast<jlong>(output.has_selection),
        static_cast<jlong>(output.switched),
        static_cast<jlong>(output.reason_code),
        static_cast<jlong>(output.selected_route_id),
        static_cast<jlong>(output.candidate_count),
        static_cast<jlong>(output.abi_version),
    };
    const jdouble out_d[3] = {
        output.selected_cost, output.quality_score, output.confidence,
    };
    env->SetLongArrayRegion(out_longs, 0, 6, out_l);
    env->SetDoubleArrayRegion(out_doubles, 0, 3, out_d);
    return env->ExceptionCheck() ? JNI_FALSE : JNI_TRUE;
#else
    (void)handle; (void)route_ids; (void)flags; (void)metrics; (void)sample_counts;
    (void)last_probe_ms; (void)profile_id; (void)now_ms; (void)max_metric_age_ms;
    (void)out_longs; (void)out_doubles;
    return JNI_FALSE;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeConfigurePacer(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jdouble bg_pacer_ratio,
    jdouble estimated_link_mbps
) {
    (void)env;
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr) return;
    ctx->scheduler.configure_pacer(
        static_cast<double>(bg_pacer_ratio),
        static_cast<double>(estimated_link_mbps)
    );
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeClassifyIpv4Tier(
    JNIEnv* env,
    jobject thiz,
    jbyteArray raw_packet
) {
    (void)thiz;
    if (raw_packet == nullptr) return -1;
    const jsize len = env->GetArrayLength(raw_packet);
    if (len < 20) return -1;

    jbyte* bytes = env->GetByteArrayElements(raw_packet, nullptr);
    if (bytes == nullptr) return -1;

    JiterPacketMeta meta{};
    const int ok = jiter_parse_ipv4_packet(
        reinterpret_cast<const uint8_t*>(bytes),
        static_cast<size_t>(len),
        &meta
    );
    env->ReleaseByteArrayElements(raw_packet, bytes, JNI_ABORT);
    return ok ? static_cast<jint>(meta.traffic_tier) : -1;
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativePoolStats(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlongArray out_stats
) {
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr || out_stats == nullptr || env->GetArrayLength(out_stats) < 4) {
        return JNI_FALSE;
    }
    const jiter::PoolStats st = ctx->pool.stats();
    jlong vals[4] = {
        static_cast<jlong>(st.capacity),
        static_cast<jlong>(st.in_use),
        static_cast<jlong>(st.peak_in_use),
        static_cast<jlong>(st.exhausted_drops),
    };
    env->SetLongArrayRegion(out_stats, 0, 4, vals);
    return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeEnqueuePacket(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray raw_packet,
    jint length,
    jlong now_ms,
    jint tier_override
) {
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr || raw_packet == nullptr || length <= 0) {
        return JNI_FALSE;
    }
    const jsize arr_len = env->GetArrayLength(raw_packet);
    if (length > arr_len) {
        return JNI_FALSE;
    }

    jbyte* bytes = env->GetByteArrayElements(raw_packet, nullptr);
    if (bytes == nullptr) {
        return JNI_FALSE;
    }

    const bool ok = ctx->scheduler.enqueue(
        reinterpret_cast<const uint8_t*>(bytes),
        static_cast<size_t>(length),
        static_cast<int64_t>(now_ms),
        static_cast<int>(tier_override)
    );
    env->ReleaseByteArrayElements(raw_packet, bytes, JNI_ABORT);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_bridge_NativeEngineBridge_nativeDequeuePacket(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong now_ms,
    jbyteArray out_buf,
    jintArray out_tier_and_len
) {
    (void)thiz;
    auto* ctx = from_handle(handle);
    if (ctx == nullptr || out_buf == nullptr || out_tier_and_len == nullptr) {
        return JNI_FALSE;
    }
    if (env->GetArrayLength(out_tier_and_len) < 2) {
        return JNI_FALSE;
    }

    jiter::PacketSlot* slot = ctx->scheduler.dequeue(static_cast<int64_t>(now_ms));
    if (slot == nullptr) {
        return JNI_FALSE;
    }

    const jsize cap = env->GetArrayLength(out_buf);
    const size_t copy_len = (slot->len <= static_cast<size_t>(cap))
        ? slot->len
        : static_cast<size_t>(cap);

    if (copy_len > 0) {
        env->SetByteArrayRegion(
            out_buf,
            0,
            static_cast<jsize>(copy_len),
            reinterpret_cast<const jbyte*>(slot->data)
        );
    }

    jint meta_out[2] = {
        static_cast<jint>(slot->meta.traffic_tier),
        static_cast<jint>(copy_len),
    };
    env->SetIntArrayRegion(out_tier_and_len, 0, 2, meta_out);
    ctx->pool.release(slot);
    return JNI_TRUE;
}

// ----------------------------------------------------------------------------
// Stage 6: JNI Bridge for Rust smoltcp Transparent Local TCP Stack
// ----------------------------------------------------------------------------

#if JITER_HAS_RUST_MATH
static JiterLocalTcpHandle* local_tcp_from_handle(jlong ptr) {
    if (ptr == 0) {
        return nullptr;
    }
    return reinterpret_cast<JiterLocalTcpHandle*>(static_cast<uintptr_t>(ptr));
}
#endif

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeIsSupported(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jlong JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeCreate(
    JNIEnv* env,
    jobject thiz,
    jint mtu,
    jlong seed
) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = jiter_local_tcp_create(
        static_cast<uint16_t>(mtu),
        static_cast<uint64_t>(seed)
    );
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
#else
    (void)mtu;
    (void)seed;
    return 0;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeDestroy(
    JNIEnv* env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h != nullptr) {
        jiter_local_tcp_destroy(h);
    }
#else
    (void)handle;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeIngestIpv4(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray pkt,
    jint length,
    jint tier,
    jlong now_ms,
    jlongArray out_meta
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr || pkt == nullptr || length <= 0 || out_meta == nullptr) {
        return -1;
    }
    if (length > env->GetArrayLength(pkt) || env->GetArrayLength(out_meta) < 3) {
        return -1;
    }
    jbyte* bytes = env->GetByteArrayElements(pkt, nullptr);
    if (bytes == nullptr) {
        return -1;
    }
    uint64_t flow_id = 0;
    uint32_t dst_ipv4_be = 0;
    uint16_t dst_port = 0;
    const int32_t res = jiter_local_tcp_ingest_ipv4(
        h,
        reinterpret_cast<const uint8_t*>(bytes),
        static_cast<size_t>(length),
        static_cast<uint8_t>(tier & 0xFF),
        static_cast<int64_t>(now_ms),
        &flow_id,
        &dst_ipv4_be,
        &dst_port
    );
    env->ReleaseByteArrayElements(pkt, bytes, JNI_ABORT);
    if (res == 1) {
        jlong meta[3] = {
            static_cast<jlong>(flow_id),
            static_cast<jlong>(dst_ipv4_be),
            static_cast<jlong>(dst_port),
        };
        env->SetLongArrayRegion(out_meta, 0, 3, meta);
    }
    return static_cast<jint>(res);
#else
    (void)env;
    (void)handle;
    (void)pkt;
    (void)length;
    (void)tier;
    (void)now_ms;
    (void)out_meta;
    return -1;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativePoll(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong now_ms
) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h != nullptr) {
        jiter_local_tcp_poll(h, static_cast<int64_t>(now_ms));
    }
#else
    (void)handle;
    (void)now_ms;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativePopTxPacket(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray out_buf
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr || out_buf == nullptr) {
        return 0;
    }
    const jsize cap = env->GetArrayLength(out_buf);
    if (cap <= 0) {
        return 0;
    }
    uint8_t tmp[2048];
    const size_t max_len = (static_cast<size_t>(cap) < sizeof(tmp))
        ? static_cast<size_t>(cap)
        : sizeof(tmp);
    const size_t n = jiter_local_tcp_pop_tx_packet(h, tmp, max_len);
    if (n > 0) {
        env->SetByteArrayRegion(
            out_buf,
            0,
            static_cast<jsize>(n),
            reinterpret_cast<const jbyte*>(tmp)
        );
    }
    return static_cast<jint>(n);
#else
    (void)env;
    (void)handle;
    (void)out_buf;
    return 0;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeRecvFromApp(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong flow_id,
    jbyteArray out_buf,
    jint max_len,
    jlong now_ms
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr || out_buf == nullptr || max_len <= 0) {
        return -2;
    }
    const jsize cap = env->GetArrayLength(out_buf);
    const jint clamped = (max_len < cap) ? max_len : cap;
    jbyte* buf = env->GetByteArrayElements(out_buf, nullptr);
    if (buf == nullptr) {
        return -2;
    }
    const int32_t res = jiter_local_tcp_recv_from_app(
        h,
        static_cast<uint64_t>(flow_id),
        reinterpret_cast<uint8_t*>(buf),
        static_cast<size_t>(clamped),
        static_cast<int64_t>(now_ms)
    );
    env->ReleaseByteArrayElements(out_buf, buf, res > 0 ? 0 : JNI_ABORT);
    return static_cast<jint>(res);
#else
    (void)env;
    (void)handle;
    (void)flow_id;
    (void)out_buf;
    (void)max_len;
    (void)now_ms;
    return -2;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeSendToApp(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong flow_id,
    jbyteArray data,
    jint offset,
    jint length,
    jlong now_ms
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr || data == nullptr || offset < 0 || length < 0) {
        return -1;
    }
    const jsize arr_len = env->GetArrayLength(data);
    if (offset + length > arr_len) {
        return -1;
    }
    jbyte* bytes = env->GetByteArrayElements(data, nullptr);
    if (bytes == nullptr) {
        return -1;
    }
    const int32_t res = jiter_local_tcp_send_to_app(
        h,
        static_cast<uint64_t>(flow_id),
        reinterpret_cast<const uint8_t*>(bytes + offset),
        static_cast<size_t>(length),
        static_cast<int64_t>(now_ms)
    );
    env->ReleaseByteArrayElements(data, bytes, JNI_ABORT);
    return static_cast<jint>(res);
#else
    (void)env;
    (void)handle;
    (void)flow_id;
    (void)data;
    (void)offset;
    (void)length;
    (void)now_ms;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeCanSendToApp(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong flow_id
) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr) {
        return -1;
    }
    return static_cast<jint>(jiter_local_tcp_can_send_to_app(h, static_cast<uint64_t>(flow_id)));
#else
    (void)handle;
    (void)flow_id;
    return -1;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeCloseFlow(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlong flow_id,
    jboolean abort
) {
    (void)env;
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h != nullptr) {
        jiter_local_tcp_close_flow(h, static_cast<uint64_t>(flow_id), abort ? 1u : 0u);
    }
#else
    (void)handle;
    (void)flow_id;
    (void)abort;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_local_LocalTcpNativeBridge_nativeGetStats(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jlongArray out_stats
) {
    (void)thiz;
#if JITER_HAS_RUST_MATH
    JiterLocalTcpHandle* h = local_tcp_from_handle(handle);
    if (h == nullptr || out_stats == nullptr || env->GetArrayLength(out_stats) < 4) {
        return;
    }
    uint32_t active = 0;
    uint64_t total = 0;
    uint64_t rx_bytes = 0;
    uint64_t tx_bytes = 0;
    jiter_local_tcp_stats(h, &active, &total, &rx_bytes, &tx_bytes);
    jlong out[4] = {
        static_cast<jlong>(active),
        static_cast<jlong>(total),
        static_cast<jlong>(rx_bytes),
        static_cast<jlong>(tx_bytes),
    };
    env->SetLongArrayRegion(out_stats, 0, 4, out);
#else
    (void)env;
    (void)handle;
    (void)out_stats;
#endif
}

/* ============================================================================
 * Stage 6.5: Native Rust ChaCha20-Poly1305 AEAD + 2048-pkt Anti-Replay Window
 * ============================================================================ */

#if JITER_HAS_RUST_MATH
static JiterAeadHandle* aead_from_handle(jlong ptr) {
    if (ptr == 0) return nullptr;
    return reinterpret_cast<JiterAeadHandle*>(static_cast<uintptr_t>(ptr));
}
#endif

JNIEXPORT jboolean JNICALL
Java_com_jiter_app_relay_NativeAeadBridge_nativeIsSupported(
    JNIEnv* env,
    jclass clazz
) {
    (void)env;
    (void)clazz;
#if JITER_HAS_RUST_MATH
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jlong JNICALL
Java_com_jiter_app_relay_NativeAeadBridge_nativeCreate(
    JNIEnv* env,
    jclass clazz,
    jbyteArray tx_key_arr,
    jbyteArray rx_key_arr,
    jbyteArray tx_iv_arr,
    jbyteArray rx_iv_arr
) {
    (void)clazz;
#if JITER_HAS_RUST_MATH
    if (tx_key_arr == nullptr || rx_key_arr == nullptr ||
        tx_iv_arr == nullptr || rx_iv_arr == nullptr) {
        return 0;
    }
    if (env->GetArrayLength(tx_key_arr) < 32 || env->GetArrayLength(rx_key_arr) < 32 ||
        env->GetArrayLength(tx_iv_arr) < 4 || env->GetArrayLength(rx_iv_arr) < 4) {
        return 0;
    }
    uint8_t tx_key[32];
    uint8_t rx_key[32];
    uint8_t tx_iv[4];
    uint8_t rx_iv[4];
    env->GetByteArrayRegion(tx_key_arr, 0, 32, reinterpret_cast<jbyte*>(tx_key));
    env->GetByteArrayRegion(rx_key_arr, 0, 32, reinterpret_cast<jbyte*>(rx_key));
    env->GetByteArrayRegion(tx_iv_arr, 0, 4, reinterpret_cast<jbyte*>(tx_iv));
    env->GetByteArrayRegion(rx_iv_arr, 0, 4, reinterpret_cast<jbyte*>(rx_iv));
    JiterAeadHandle* h = jiter_aead_create(tx_key, rx_key, tx_iv, rx_iv);
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
#else
    (void)env;
    (void)tx_key_arr;
    (void)rx_key_arr;
    (void)tx_iv_arr;
    (void)rx_iv_arr;
    return 0;
#endif
}

JNIEXPORT void JNICALL
Java_com_jiter_app_relay_NativeAeadBridge_nativeDestroy(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
#if JITER_HAS_RUST_MATH
    JiterAeadHandle* h = aead_from_handle(handle);
    if (h != nullptr) {
        jiter_aead_destroy(h);
    }
#else
    (void)handle;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_relay_NativeAeadBridge_nativeEncryptInto(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jint session_id,
    jint sequence,
    jbyteArray aad_arr,
    jint aad_off,
    jint aad_len,
    jbyteArray plain_arr,
    jint plain_off,
    jint plain_len,
    jbyteArray out_arr,
    jint out_off
) {
    (void)clazz;
#if JITER_HAS_RUST_MATH
    JiterAeadHandle* h = aead_from_handle(handle);
    if (h == nullptr || aad_arr == nullptr || plain_arr == nullptr || out_arr == nullptr) {
        return -1;
    }
    if (aad_off < 0 || aad_len < 0 || aad_len > 64 ||
        plain_off < 0 || plain_len < 0 || plain_len > 2000 ||
        out_off < 0) {
        return -1;
    }
    const jsize aad_cap = env->GetArrayLength(aad_arr);
    const jsize plain_cap = env->GetArrayLength(plain_arr);
    const jsize out_cap = env->GetArrayLength(out_arr);
    if (aad_off + aad_len > aad_cap ||
        plain_off + plain_len > plain_cap ||
        out_off + plain_len + 16 > out_cap) {
        return -1;
    }
    uint8_t aad_buf[64];
    uint8_t plain_buf[2048];
    uint8_t out_buf[2048];
    if (aad_len > 0) {
        env->GetByteArrayRegion(aad_arr, aad_off, aad_len, reinterpret_cast<jbyte*>(aad_buf));
    }
    if (plain_len > 0) {
        env->GetByteArrayRegion(plain_arr, plain_off, plain_len, reinterpret_cast<jbyte*>(plain_buf));
    }
    const int32_t written = jiter_aead_encrypt(
        h,
        static_cast<uint32_t>(session_id),
        static_cast<uint32_t>(sequence),
        aad_buf,
        static_cast<size_t>(aad_len),
        plain_buf,
        static_cast<size_t>(plain_len),
        out_buf,
        sizeof(out_buf)
    );
    if (written <= 0 || out_off + written > out_cap) {
        return -1;
    }
    env->SetByteArrayRegion(out_arr, out_off, written, reinterpret_cast<const jbyte*>(out_buf));
    return static_cast<jint>(written);
#else
    (void)env;
    (void)handle;
    (void)session_id;
    (void)sequence;
    (void)aad_arr;
    (void)aad_off;
    (void)aad_len;
    (void)plain_arr;
    (void)plain_off;
    (void)plain_len;
    (void)out_arr;
    (void)out_off;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_jiter_app_relay_NativeAeadBridge_nativeDecryptInto(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jint session_id,
    jint sequence,
    jbyteArray aad_arr,
    jint aad_off,
    jint aad_len,
    jbyteArray ct_arr,
    jint ct_off,
    jint ct_len,
    jbyteArray out_arr,
    jint out_off
) {
    (void)clazz;
#if JITER_HAS_RUST_MATH
    JiterAeadHandle* h = aead_from_handle(handle);
    if (h == nullptr || aad_arr == nullptr || ct_arr == nullptr || out_arr == nullptr) {
        return -1;
    }
    if (aad_off < 0 || aad_len < 0 || aad_len > 64 ||
        ct_off < 0 || ct_len < 16 || ct_len > 2048 ||
        out_off < 0) {
        return -1;
    }
    const jsize aad_cap = env->GetArrayLength(aad_arr);
    const jsize ct_cap = env->GetArrayLength(ct_arr);
    const jsize out_cap = env->GetArrayLength(out_arr);
    const jint plain_expected = ct_len - 16;
    if (aad_off + aad_len > aad_cap ||
        ct_off + ct_len > ct_cap ||
        out_off + plain_expected > out_cap) {
        return -1;
    }
    uint8_t aad_buf[64];
    uint8_t ct_buf[2048];
    uint8_t out_buf[2048];
    if (aad_len > 0) {
        env->GetByteArrayRegion(aad_arr, aad_off, aad_len, reinterpret_cast<jbyte*>(aad_buf));
    }
    env->GetByteArrayRegion(ct_arr, ct_off, ct_len, reinterpret_cast<jbyte*>(ct_buf));
    const int32_t written = jiter_aead_decrypt(
        h,
        static_cast<uint32_t>(session_id),
        static_cast<uint32_t>(sequence),
        aad_buf,
        static_cast<size_t>(aad_len),
        ct_buf,
        static_cast<size_t>(ct_len),
        out_buf,
        sizeof(out_buf)
    );
    if (written < 0 || out_off + written > out_cap) {
        return -1;
    }
    if (written > 0) {
        env->SetByteArrayRegion(out_arr, out_off, written, reinterpret_cast<const jbyte*>(out_buf));
    }
    return static_cast<jint>(written);
#else
    (void)env;
    (void)handle;
    (void)session_id;
    (void)sequence;
    (void)aad_arr;
    (void)aad_off;
    (void)aad_len;
    (void)ct_arr;
    (void)ct_off;
    (void)ct_len;
    (void)out_arr;
    (void)out_off;
    return -1;
#endif
}

/*
 * TTL65 read-only diagnostic result layout (nine integers):
 *   0 status, 1 IP version, 2 TTL/Hop Limit, 3 header length,
 *   4 IP total length, 5 IP payload length, 6 TTL65 match,
 *   7 checksum state, 8 trailing byte count.
 */
static jintArray ttl65_report_to_array(
    JNIEnv* env,
    const JiterTtl65Report* report) {
    jint values[9];
    jintArray result;

    if (report == nullptr) {
        return nullptr;
    }

    values[0] = static_cast<jint>(report->status);
    values[1] = static_cast<jint>(report->ip_version);
    values[2] = static_cast<jint>(report->ttl_or_hop_limit);
    values[3] = static_cast<jint>(report->header_len);
    values[4] = static_cast<jint>(report->total_len);
    values[5] = static_cast<jint>(report->payload_len);
    values[6] = static_cast<jint>(report->ttl65_match);
    values[7] = static_cast<jint>(report->checksum_valid);
    values[8] = static_cast<jint>(report->trailing_bytes);

    result = env->NewIntArray(9);
    if (result == nullptr) {
        return nullptr;
    }
    env->SetIntArrayRegion(result, 0, 9, values);
    return result;
}

JNIEXPORT jintArray JNICALL
Java_com_jiter_app_ttl65_Ttl65NativeBridge_nativeInspect(
    JNIEnv* env,
    jobject thiz,
    jbyteArray pkt,
    jboolean enabled) {
    JiterTtl65Report rep{};
    (void)thiz;

    if (enabled == JNI_FALSE) {
        // Disabled mode is handled by the C validator before packet access.
        (void)jiter_ttl65_inspect(nullptr, 0u, 0u, &rep);
    } else if (pkt == nullptr) {
        (void)jiter_ttl65_inspect(nullptr, 0u, 1u, &rep);
    } else {
        const jsize len = env->GetArrayLength(pkt);
        if (len <= 0) {
            (void)jiter_ttl65_inspect(nullptr, 0u, 1u, &rep);
        } else {
            jbyte* bytes = env->GetByteArrayElements(pkt, nullptr);
            if (bytes == nullptr) {
                (void)jiter_ttl65_inspect(nullptr, 0u, 1u, &rep);
            } else {
                (void)jiter_ttl65_inspect(
                    reinterpret_cast<const uint8_t*>(bytes),
                    static_cast<size_t>(len),
                    1u,
                    &rep);
                // Read-only inspection: never copy the packet back to Java.
                env->ReleaseByteArrayElements(pkt, bytes, JNI_ABORT);
            }
        }
    }

    return ttl65_report_to_array(env, &rep);
}

} // extern "C"
