#include "SecureClient.h"

// wolfSSL is only pulled in when explicitly enabled. This keeps the default SDK
// build free of the wolfSSL dependency while leaving a single, well-defined
// integration point for the TLS 1.3 transport.
#if defined(FREEINK_NET_WOLFSSL)
#include <wolfssl/ssl.h>
#include <stdlib.h>
#endif

namespace freeink {

bool SecureClient::tls13Available() {
#if defined(FREEINK_NET_WOLFSSL)
  return true;
#else
  return false;
#endif
}

SecureClient::~SecureClient() { stop(); }

void SecureClient::setCACert(const char* rootCA) { _rootCA = rootCA; }
void SecureClient::setInsecure() { _insecure = true; }
void SecureClient::setTls12Only(const bool enabled) { _tls12Only = enabled; }

#if defined(FREEINK_NET_WOLFSSL)

namespace {
// Bridge wolfSSL's I/O to the underlying WiFiClient transport.
int wcSend(WOLFSSL* /*ssl*/, char* buf, int sz, void* ctx) {
  auto* t = static_cast<WiFiClient*>(ctx);
  const int n = t->write(reinterpret_cast<const uint8_t*>(buf), sz);
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
  if (Serial) Serial.printf("[SecNet] send sz=%d -> n=%d free=%u max=%u\n", sz, n, (unsigned)ESP.getFreeHeap(),
                            (unsigned)ESP.getMaxAllocHeap());
#endif
  if (n <= 0) {
    // A dead transport must surface as CONN_CLOSE: mapping it to WANT_WRITE
    // makes the handshake spin until the deadline instead of failing fast.
    if (!t->connected()) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return WOLFSSL_CBIO_ERR_WANT_WRITE;
  }
  return n;
}
int wcRecv(WOLFSSL* /*ssl*/, char* buf, int sz, void* ctx) {
  auto* t = static_cast<WiFiClient*>(ctx);
  if (!t->connected() && t->available() == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
  if (t->available() == 0) return WOLFSSL_CBIO_ERR_WANT_READ;
  const int n = t->read(reinterpret_cast<uint8_t*>(buf), sz);
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
  if (Serial) Serial.printf("[SecNet] recv sz=%d -> n=%d avail=%d free=%u max=%u\n", sz, n, t->available(),
                            (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
#endif
  if (n <= 0) return WOLFSSL_CBIO_ERR_WANT_READ;
  return n;
}

bool isWantIo(const int err) {
  // Only the wolfSSL_get_error() codes. The WOLFSSL_CBIO_ERR_* callback return
  // codes never come out of wolfSSL_get_error and collide with fatal wolfCrypt
  // errors (MP_MEM is -2 == WOLFSSL_CBIO_ERR_WANT_READ); matching them here made
  // an out-of-memory handshake spin until the deadline instead of failing fast.
  return err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE;
}

#if defined(CROSSPOINT_TLS_HEAP_TRACE)
// Exact attribution of every wolfSSL handshake allocation (test/diagnostic
// builds only, via `-DCROSSPOINT_TLS_HEAP_TRACE=1`; the wolfSSL build then
// routes XMALLOC through WOLFSSL_DEBUG_MEMORY so the callbacks receive the
// allocating function name + line). No heap is used here: fixed-size live
// table, linear scan. This is what settled the X4 CDN-hop MEMORY_E (-125) at
// the ~4.1 KiB Certificate-record grow: hop1 (release-assets CDN, RSA cert)
// drops to free=3708 / max=2420 before the grow, so nothing fits.
namespace {
struct HeapLiveEntry {
  void* ptr;
  uint32_t size;
  char func[20];
  uint16_t line;
};
constexpr int kLiveMax = 320;
HeapLiveEntry gLive[kLiveMax];
int gLiveCnt = 0;
int64_t gLiveBytes = 0;
int64_t gPeakLive = 0;
uint32_t gPeakSingle = 0;
uint32_t gAllocCnt = 0;
uint32_t gFreeCnt = 0;
uint32_t gMissed = 0;

void recordLive(void* ptr, uint32_t size, const char* func, uint16_t line) {
  if (size > gPeakSingle) gPeakSingle = size;
  gLiveBytes += (int64_t)size;
  if (gLiveBytes > gPeakLive) gPeakLive = gLiveBytes;
  if (gLiveCnt < kLiveMax) {
    HeapLiveEntry& e = gLive[gLiveCnt++];
    e.ptr = ptr;
    e.size = size;
    e.line = line;
    int i = 0;
    if (func) {
      for (; i < 19 && func[i]; ++i) e.func[i] = func[i];
    }
    e.func[i] = '\0';
  } else {
    gMissed++;
  }
}
void dropLive(void* ptr) {
  for (int i = 0; i < gLiveCnt; ++i) {
    if (gLive[i].ptr == ptr) {
      gLiveBytes -= (int64_t)gLive[i].size;
      gLive[i] = gLive[--gLiveCnt];
      return;
    }
  }
}

void* hpAlloc(size_t size, const char* func, unsigned int line) {
  void* p = malloc(size);
  gAllocCnt++;
  if (p) recordLive(p, (uint32_t)size, func, (uint16_t)line);
  return p;
}
void hpFree(void* ptr, const char* /*func*/, unsigned int /*line*/) {
  gFreeCnt++;
  if (ptr) dropLive(ptr);
  free(ptr);
}
void* hpRealloc(void* ptr, size_t size, const char* func, unsigned int line) {
  if (ptr) dropLive(ptr);
  void* p = realloc(ptr, size);
  if (p) recordLive(p, (uint32_t)size, func, (uint16_t)line);
  return p;
}

void dumpHeapStat(const char* label) {
  if (!Serial) return;
  Serial.printf("[SecNet] heapstat (%s): live=%lld peak=%lld peakSingle=%u allocs=%u frees=%u missed=%u / heap free=%u max=%u\n",
                label, (long long)gLiveBytes, (long long)gPeakLive, (unsigned)gPeakSingle, gAllocCnt, gFreeCnt,
                gMissed, (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  // Report the largest live allocations (the likely holders of the working set).
  for (int k = 0; k < 10 && k < gLiveCnt; ++k) {
    int best = -1;
    for (int i = 0; i < gLiveCnt; ++i) {
      if (best < 0 || gLive[i].size > gLive[best].size) best = i;
    }
    if (best < 0) break;
    Serial.printf("  [live %6u B] %-20s:%u\n", (unsigned)gLive[best].size, gLive[best].func, (unsigned)gLive[best].line);
    gLive[best].size = 0;
  }
}
}  // namespace heap-trace
#endif  // CROSSPOINT_TLS_HEAP_TRACE
}  // namespace

int SecureClient::connectWithMethod(const char* host, uint16_t port, void* method, const char* label) {
#if defined(FREEINK_WOLFSSL_DEBUG)
  // Routes wolfSSL's internal trace through wolfSSL_Arduino_Serial_Print (the
  // application provides that hook). Shows exactly where a handshake stalls.
  static bool debugEnabled = false;
  if (!debugEnabled) {
    wolfSSL_Debugging_ON();
    debugEnabled = true;
  }
#endif
  const uint32_t started = millis();
  stop();
  if (!_transport.connect(host, port)) {
    if (Serial) Serial.printf("[SecureClient] TCP connect failed (%s): %s:%u\n", label, host, port);
    return 0;
  }

#if defined(CROSSPOINT_TLS_HEAP_TRACE)
  // One-time install of wolfSSL's public allocator hooks (no wolfSSL source
  // edits; the func/line args are supplied by WOLFSSL_DEBUG_MEMORY in the
  // device_test build). Counters are reset per connection attempt so the
  // dump isolates the current handshake's allocation footprint.
  static bool tracedOnce = false;
  if (!tracedOnce) {
    wolfSSL_SetAllocators(hpAlloc, hpFree, hpRealloc);
    tracedOnce = true;
  }
  gLiveCnt = 0;
  gLiveBytes = 0;
  gPeakLive = 0;
  gPeakSingle = 0;
  gAllocCnt = 0;
  gFreeCnt = 0;
  gMissed = 0;
#endif

  auto* ctx = wolfSSL_CTX_new(static_cast<WOLFSSL_METHOD*>(method));
  if (!ctx) {
    if (Serial) Serial.printf("[SecureClient] CTX alloc failed (%s), free heap %u\n", label, (unsigned)ESP.getFreeHeap());
    _transport.stop();
    return 0;
  }
  _ctx = ctx;

  if (_insecure) {
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, nullptr);
  } else if (_rootCA) {
    wolfSSL_CTX_load_verify_buffer(ctx, reinterpret_cast<const unsigned char*>(_rootCA),
                                   strlen(_rootCA), WOLFSSL_FILETYPE_PEM);
  }
  wolfSSL_SetIORecv(ctx, wcRecv);
  wolfSSL_SetIOSend(ctx, wcSend);

  // Limit the client's cipher offer to ephemeral ECDHE suites. Static-RSA and
  // DHE key exchange suites (which wolfSSL places at the tail of the default
  // list) force 2048-bit RSA/DH public-key math, whose fast-math bignum
  // temporaries OOM on the X4's fragmented heap (~26 KB free, ~18 KB max
  // contiguous at GitHub Release download time). GitHub itself picks a cheap
  // ECDHE-ECDSA suite so a single-TLS-session fetch never notices, but the
  // Release asset CDN (release-assets.githubusercontent.com) holds an RSA
  // certificate and prefers static-RSA key exchange, so the second hop OOMs
  // mid-handshake. With an ECDHE-only offer the client-side work is always a
  // small Curve25519 keygen regardless of the peer's certificate type.
  static const char* const kCipherList =
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-ECDSA-AES128-SHA256:"
      "ECDHE-RSA-AES128-SHA256:"
      "ECDHE-ECDSA-AES256-SHA384:"
      "ECDHE-RSA-AES256-SHA384";
  if (wolfSSL_CTX_set_cipher_list(ctx, kCipherList) != WOLFSSL_SUCCESS) {
    if (Serial) Serial.printf("[SecureClient] cipher list rejected (%s)\n", label);
    stop();
    return 0;
  }

  auto* ssl = wolfSSL_new(ctx);
  if (!ssl) {
    if (Serial) Serial.printf("[SecureClient] SSL alloc failed (%s), free heap %u\n", label, (unsigned)ESP.getFreeHeap());
    stop();
    return 0;
  }
  _ssl = ssl;
  wolfSSL_SetIOReadCtx(ssl, &_transport);
  wolfSSL_SetIOWriteCtx(ssl, &_transport);
  wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, strlen(host));
#if defined(HAVE_MAX_FRAGMENT)
  // The X4 may have only ~11 KB free after WiFi and a TLS handshake. Without
  // RFC 6066 MFL, an HTTP server can send a 16 KB application-data record and
  // wolfSSL fails with MEMORY_E before decrypting even the status line.
  const int maxFragmentResult = wolfSSL_UseMaxFragment(ssl, WOLFSSL_MFL_2_11);
  if (maxFragmentResult != WOLFSSL_SUCCESS) {
    if (Serial) Serial.printf("[SecureClient] max fragment setup failed (%s): %d\n", label, maxFragmentResult);
    stop();
    return 0;
  }
#endif
#if defined(WOLFSSL_TLS13) && defined(HAVE_CURVE25519)
  // MEMFIX-PORT: pin the TLS 1.3 key_share to X25519. wolfSSL's default is a
  // P-256 share, generated with fast-math bignums that WOLFSSL_SMALL_STACK
  // heap-allocates at ~4KB apiece (FP_MAX_BITS-sized) -- at the free-heap
  // levels a reading session leaves (~45-50KB) that keygen fails with MP_MEM
  // and the ClientHello is never sent. Curve25519 uses fixed 32-byte field
  // arithmetic with no bignum temporaries. A server without X25519 answers
  // with a HelloRetryRequest and wolfSSL falls back to its group list.
  wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519);
#endif

  // The recv callback is non-blocking (returns WANT_READ when no bytes are
  // buffered), so wolfSSL_connect must be retried across handshake round-trips
  // rather than called once.
  // Handshake trace is diagnose-only (CROSSPOINT_TLS_HEAP_TRACE / device_test
  // builds): the ~672 B ring buffer must not ride along in release firmware,
  // where every connect would allocate it unconditionally.
  const uint32_t deadline = millis() + 15000;
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
  struct TraceStep {
    uint32_t ms;
    int err;
    uint32_t freeH;
    uint32_t maxA;
    int avail;
    uint8_t conn;
  };
  TraceStep trace[28];
  int traceIdx = 0;
  auto dumpTrace = [&]() {
    const int n = traceIdx < 28 ? traceIdx : 28;
    const int base = traceIdx < 28 ? 0 : traceIdx - 28;
    if (Serial) {
      Serial.printf("[SecureClient] handshake trace (%s):\n", label);
      for (int i = 0; i < n; ++i) {
        const TraceStep& t = trace[(base + i) % 28];
        Serial.printf("  [%4lu ms] err=%d free=%u max=%u avail=%d conn=%u\n", (unsigned long)t.ms, t.err,
                      (unsigned)t.freeH, (unsigned)t.maxA, t.avail, t.conn);
      }
    }
  };
#endif
  int ret;
  while ((ret = wolfSSL_connect(ssl)) != WOLFSSL_SUCCESS) {
    const int err = wolfSSL_get_error(ssl, ret);
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
    trace[traceIdx % 28] = {(uint32_t)(millis() - started), err, (uint32_t)ESP.getFreeHeap(),
                            (uint32_t)ESP.getMaxAllocHeap(), _transport.available(),
                            (uint8_t)_transport.connected()};
    traceIdx++;
#endif
    if (!isWantIo(err)) {
      if (Serial) {
        Serial.printf("[SecureClient] wolfSSL_connect failed (%s): %d (free heap %u, max alloc %u)\n", label, err,
                      (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
      }
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
      dumpHeapStat(label);
      dumpTrace();
#endif
      stop();
      return 0;
    }
    if (static_cast<int32_t>(millis() - deadline) >= 0) {
      if (Serial) {
        Serial.printf("[SecureClient] handshake timeout (%s): last err %d, transport %s, free heap %u\n", label, err,
                      _transport.connected() ? "up" : "down", (unsigned)ESP.getFreeHeap());
      }
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
      dumpTrace();
#endif
      stop();
      return 0;
    }
    delay(5);
  }
  _connected = true;
#if defined(CROSSPOINT_TLS_HEAP_TRACE)
  dumpHeapStat(label);
#endif
  if (Serial) {
    Serial.printf("[SecureClient] handshake ok (%s): %s / %s in %lu ms\n", label, wolfSSL_get_version(ssl),
                  wolfSSL_get_cipher(ssl), (unsigned long)(millis() - started));
  }
  return 1;
}

int SecureClient::connect(const char* host, uint16_t port) {
  if (_tls12Only) {
    return connectWithMethod(host, port, wolfTLSv1_2_client_method(), "tls1.2-only");
  }

  // Negotiate the highest mutually supported version rather than pinning TLS 1.3:
  // self-hosted / Let's Encrypt nginx often tops out at TLS 1.2, and a 1.3-only
  // client fails those handshakes outright. v23 still selects 1.3 when the peer
  // offers it (WOLFSSL_TLS13 is enabled) and falls back to 1.2 otherwise.
  if (connectWithMethod(host, port, wolfSSLv23_client_method(), "auto")) return 1;

  // Some TLS 1.2-only servers are intolerant of a TLS 1.3-capable ClientHello
  // and abort with a fatal handshake_failure alert. Retry with an explicit
  // TLS 1.2 ClientHello before giving up.
  if (Serial) Serial.println("[SecureClient] retrying with TLS 1.2-only handshake");
  return connectWithMethod(host, port, wolfTLSv1_2_client_method(), "tls1.2");
}

int SecureClient::connect(IPAddress ip, uint16_t port) {
  char host[16];
  snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
  return connect(host, port);
}

size_t SecureClient::write(const uint8_t* buf, size_t size) {
  if (!_connected) return 0;
  const int n = wolfSSL_write(static_cast<WOLFSSL*>(_ssl), buf, size);
  return n > 0 ? static_cast<size_t>(n) : 0;
}

int SecureClient::read(uint8_t* buf, size_t size) {
  if (!_connected) return -1;
  auto* ssl = static_cast<WOLFSSL*>(_ssl);
  const int n = wolfSSL_read(ssl, buf, size);
  if (n > 0) return n;

  const int err = wolfSSL_get_error(ssl, n);
  if (isWantIo(err)) return 0;
  if (err == WOLFSSL_ERROR_ZERO_RETURN) {
    if (Serial) {
      Serial.printf("[SecureClient] wolfSSL_read closed cleanly: transport %s, raw available %d, pending %d, free heap %u\n",
                    _transport.connected() ? "up" : "down", _transport.available(), wolfSSL_pending(ssl),
                    (unsigned)ESP.getFreeHeap());
    }
    _connected = false;
    return 0;
  }
  if (Serial) {
    Serial.printf("[SecureClient] wolfSSL_read failed: ret %d, err %d, transport %s, raw available %d, pending %d, "
                  "free heap %u\n",
                  n, err, _transport.connected() ? "up" : "down", _transport.available(), wolfSSL_pending(ssl),
                  (unsigned)ESP.getFreeHeap());
  }
  _connected = false;
  return -1;
}

int SecureClient::available() {
  if (!_connected) return 0;
  return wolfSSL_pending(static_cast<WOLFSSL*>(_ssl)) + _transport.available();
}

void SecureClient::stop() {
  if (_ssl) { wolfSSL_free(static_cast<WOLFSSL*>(_ssl)); _ssl = nullptr; }
  if (_ctx) { wolfSSL_CTX_free(static_cast<WOLFSSL_CTX*>(_ctx)); _ctx = nullptr; }
  _transport.stop();
  _connected = false;
}

uint8_t SecureClient::connected() { return _connected && _transport.connected(); }

#else  // !FREEINK_NET_WOLFSSL — inert stub so the SDK builds without wolfSSL.

int SecureClient::connect(const char* host, uint16_t port) {
  (void)host; (void)port;
  if (Serial) Serial.println("[SecureClient] TLS 1.3 unavailable: build with -DFREEINK_NET_WOLFSSL=1");
  return 0;
}
int SecureClient::connect(IPAddress ip, uint16_t port) { (void)ip; (void)port; return 0; }
size_t SecureClient::write(const uint8_t* buf, size_t size) { (void)buf; (void)size; return 0; }
int SecureClient::read(uint8_t* buf, size_t size) { (void)buf; (void)size; return -1; }
int SecureClient::available() { return 0; }
void SecureClient::stop() { _transport.stop(); _connected = false; }
uint8_t SecureClient::connected() { return 0; }

#endif

// --- transport-agnostic single-byte helpers (shared) ---
size_t SecureClient::write(uint8_t b) { return write(&b, 1); }
int SecureClient::read() {
  uint8_t b;
  return read(&b, 1) == 1 ? b : -1;
}
int SecureClient::peek() { return -1; }
void SecureClient::flush() {}

}  // namespace freeink
