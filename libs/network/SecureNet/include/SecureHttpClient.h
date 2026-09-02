#pragma once

// FreeInk SDK — minimal HTTPS client over SecureClient (wolfSSL TLS 1.3).
//
// Self-contained on purpose: it does NOT wrap Arduino HTTPClient. HTTPClient's
// begin() takes a NetworkClient&, but SecureClient is a plain Arduino Client
// (it owns a WiFiClient transport and runs wolfSSL on top), so it can't bind to
// that API. Instead this implements the small slice of HTTP/1.1 that firmware
// needs — GET/POST/PUT with custom headers and a buffered response body —
// directly over SecureClient, handling Content-Length, chunked, and
// connection-close-delimited responses. Connections are kept alive and reused
// across requests to the same scheme://host:port (see setReuse), so a burst of
// requests — an OPDS crawl, a sync exchange, a multi-file download — pays for
// one TLS handshake instead of one per request.
//
// Usage:
//   SecureHttpClient http;
//   http.setInsecure();                 // or http.setCACert(rootPem)
//   if (http.begin("https://host/path")) {
//     http.addHeader("Accept", "application/json");
//     int code = http.GET();            // < 0 on transport failure
//     const std::string& body = http.getString();
//     http.end();
//   }
//
// Header-only. Redirects are returned to the caller by default; opt in to
// following them with setFollowRedirects().
//
// OPT-IN: requires -DFREEINK_NET_WOLFSSL=1 for TLS. With the flag off,
// SecureClient is an inert stub and https requests fail at connect()
// (GET()/POST() return -1); plain-http URLs still work over the WiFiClient
// transport.

#include <Arduino.h>
#include <WiFiClient.h>
#include <base64.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "SecureClient.h"

namespace freeink {

class SecureHttpClient {
public:
  using DataCallback = std::function<bool(const uint8_t *data, size_t len)>;
  using AbortCallback = std::function<bool()>;
  // (bytes so far, total from Content-Length or 0 when unknown).
  // Return false to abort the transfer.
  using ProgressCallback = std::function<bool(size_t downloaded, size_t total)>;

  SecureHttpClient() = default;
  ~SecureHttpClient() { end(); }
  // Non-copyable: owns a live connection and a Client* into its own members.
  SecureHttpClient(const SecureHttpClient &) = delete;
  SecureHttpClient &operator=(const SecureHttpClient &) = delete;

  // Skip peer verification (SecureClient does likewise). Required today because
  // the wolfSSL transport has no CA bundle wired up; see setCACert().
  void setInsecure() { _insecure = true; }
  // Verify against a single PEM root. Clears the insecure flag.
  void setCACert(const char *rootCA) {
    _rootCA = rootCA;
    _insecure = false;
  }
  void setTimeout(uint32_t ms) { _timeoutMs = ms; }
  // Progress reporting for response bodies (download meters). Called after
  // each delivered chunk with the running byte count; never called for
  // drained redirect bodies. Returning false aborts the transfer (reported
  // via callbackAborted()). Clear with nullptr.
  void setProgressCallback(const ProgressCallback &progress) {
    _progress = progress;
  }
  // Follow up to maxHops redirect hops (default 0: 3xx responses are returned
  // to the caller, matching the previous behavior). While following, the
  // intermediate 3xx bodies are drained and discarded; only the final
  // response reaches the caller. 303 — and, per long-standing convention,
  // 301/302 after a POST — continue as GET without the request body; 307/308
  // preserve method and body.
  void setFollowRedirects(int maxHops) {
    _followRedirects = maxHops < 0 ? 0 : maxHops;
  }
  // Allow a redirect to step down from https to http. Off by default, because
  // the downgrade silently drops transport security; when refused, following
  // stops and the caller sees the 3xx.
  void setAllowRedirectDowngrade(bool allow) {
    _allowRedirectDowngrade = allow;
  }
  // HTTP Basic authentication, sent on every request while set (OPDS servers
  // commonly protect their catalogs this way). An empty user disables it; an
  // empty password with a non-empty user is valid per RFC 7617.
  void setBasicAuth(const std::string &user, const std::string &pass) {
    _authUser = user;
    _authPass = pass;
  }
  void clearBasicAuth() {
    _authUser.clear();
    _authPass.clear();
  }
  // Identify the client. Sent on every request: several CDNs (notably
  // Cloudflare in front of OPDS catalogs) answer UA-less requests with 403.
  void setUserAgent(const std::string &ua) { _userAgent = ua; }
  // Keep the connection open between requests to the same scheme://host:port
  // (the default). Reusing the TLS session skips a full handshake per request —
  // seconds of latency plus the ECC/RSA heap spike on PSRAM-less boards.
  // setReuse(false) restores connection-per-request behavior.
  void setReuse(bool reuse) { _reuse = reuse; }
  // Force TLS 1.2 for peers where TLS 1.3 record processing exceeds the
  // available contiguous heap on small targets.
  void setTls12Only(bool enabled) { _tls12Only = enabled; }

  // Parse the URL and reset per-request state. Returns false on a malformed
  // URL.
  bool begin(const std::string &url) {
    _headers.clear();
    _body.clear();
    _status = 0;
    return parseUrl(url, _scheme, _host, _path, _port);
  }
  // Closes the kept-alive connection (if any). Call when done with a server;
  // the next request transparently reconnects.
  void end() { closeConnection(); }

  void addHeader(const std::string &name, const std::string &value) {
    _headers.push_back(name + ": " + value + "\r\n");
  }

  int GET() { return sendRequest("GET", nullptr, 0); }
  int GET(const DataCallback &onData,
          const AbortCallback &shouldAbort = nullptr) {
    return sendRequest("GET", nullptr, 0, onData, shouldAbort);
  }
  int POST(const std::string &payload) {
    return sendRequest("POST",
                       reinterpret_cast<const uint8_t *>(payload.data()),
                       payload.size());
  }
  int sendRequest(const char *method, const std::string &payload) {
    return sendRequest(method,
                       reinterpret_cast<const uint8_t *>(payload.data()),
                       payload.size());
  }

  // Performs the request and reads the full response body. Returns the HTTP
  // status code, or -1 if the connection or status line could not be read. The
  // body (which may be empty or, on a mid-stream drop, truncated) is available
  // via getString().
  int sendRequest(const char *method, const uint8_t *payload,
                  size_t payloadLen) {
    return sendRequest(
        method, payload, payloadLen, [this](const uint8_t *data, size_t len) {
          _body.append(reinterpret_cast<const char *>(data), len);
          return true;
        });
  }

  // Performs the request and streams the response body to `onData` as chunks
  // arrive. Returns the HTTP status code, or -1 on transport/header failure.
  // Inspect responseComplete(), callbackAborted(), and aborted() to distinguish
  // an incomplete body from a caller-initiated stop.
  int sendRequest(const char *method, const uint8_t *payload, size_t payloadLen,
                  const DataCallback &onData,
                  const AbortCallback &shouldAbort = nullptr) {
    std::string activeMethod = method;
    const uint8_t *activePayload = payload;
    size_t activePayloadLen = payloadLen;
    for (int hop = 0;; ++hop) {
      const int status = sendRequestOnce(activeMethod.c_str(), activePayload,
                                         activePayloadLen, onData, shouldAbort);
      if (status < 0 || hop >= _followRedirects || !isRedirectStatus(status))
        return status;

      const char *location = getHeader("location");
      if (!location || !*location)
        return status;
      const std::string base = _scheme + "://" + hostHeader() + _path;
      std::string next;
      if (!resolveUrl(base, location, next))
        return status;
      std::string scheme;
      std::string host;
      std::string path;
      uint16_t port = 0;
      if (!parseUrl(next, scheme, host, path, port))
        return status;
      // Refuse to silently drop transport security: a https -> http redirect
      // stops here (the caller sees the 3xx) unless explicitly allowed.
      if (_scheme == "https" && scheme == "http" && !_allowRedirectDowngrade)
        return status;
      _scheme = scheme;
      _host = host;
      _path = path;
      _port = port;

      // 303 always continues as GET; after 301/302, long-standing convention
      // downgrades POST to GET too. 307/308 preserve method and body.
      if ((status == 301 || status == 302 || status == 303) &&
          activeMethod != "GET" && activeMethod != "HEAD") {
        activeMethod = "GET";
        activePayload = nullptr;
        activePayloadLen = 0;
      }
    }
  }

  // One request/response transaction against the URL state — never follows
  // redirects. When following is enabled and the response is a 3xx, its body
  // is drained but NOT delivered to onData (only the final response's body
  // reaches the caller's sink).
  int sendRequestOnce(const char *method, const uint8_t *payload,
                      size_t payloadLen, const DataCallback &onData,
                      const AbortCallback &shouldAbort = nullptr) {
    _status = 0;
    _body.clear();
    _responseHeaders.clear();
    _location.reset();
    _contentLength = 0;
    _haveContentLength = false;
    _haveContentRange = false;
    _bodyComplete = false;
    _callbackAborted = false;
    _aborted = false;

    // One transparent retry: a keep-alive server may close the connection
    // between requests at any time, and the race surfaces as a write failure
    // or a missing status line on a socket that looked connected. That is a
    // property of the reused connection, not of the request, so it earns one
    // attempt on a fresh connection. A request that failed on a fresh
    // connection is a real error and is not retried.
    for (int attempt = 0; attempt < 2; ++attempt) {
      const bool reusing = connectionMatches();
      if (isAborted(shouldAbort))
        return -1;
      if (!ensureConnected())
        return -1;

      if (!writeRequest(method, payload, payloadLen)) {
        closeConnection();
        if (reusing && attempt == 0)
          continue;
        return -1;
      }

      const unsigned long headerDeadline = millis() + _timeoutMs;
      char line[MAX_HEADER_LINE + 1];
      if (!readLine(*_conn, line, sizeof(line), headerDeadline, shouldAbort)) {
        closeConnection();
        if (reusing && attempt == 0 && !_aborted)
          continue;
        return -1;
      }
      // "HTTP/1.1 200 OK" — the status code starts at offset 9.
      _status = strlen(line) >= 12 ? atoi(line + 9) : 0;
      // HTTP/1.0 peers default to connection-per-request; only an explicit
      // Connection: keep-alive header (below) overrides that.
      bool keepAlive = strncmp(line, "HTTP/1.0 ", 9) != 0;

      bool transferEncodingPresent = false;
      bool transferEncodingChunked = false;
      bool transferEncodingIdentity = false;
      size_t headerCount = 0;
      for (;;) {
        bool headerTruncated = false;
        if (!readLine(*_conn, line, sizeof(line), headerDeadline, shouldAbort,
                      &headerTruncated)) {
          closeConnection();
          return -1;
        }
        if (line[0] == '\0')
          break; // end of headers
        if (++headerCount > MAX_RESPONSE_HEADERS) {
          closeConnection();
          return -1;
        }
        // The complete line was drained, but truncated values are not safe to
        // expose or use for HTTP framing/redirect decisions.
        if (headerTruncated)
          continue;

        char *colon = strchr(line, ':');
        if (!colon)
          continue;
        *colon = '\0';
        char *value = colon + 1;
        while (*value == ' ' || *value == '\t')
          ++value;
        char *valueEnd = value + strlen(value);
        while (valueEnd > value &&
               (valueEnd[-1] == ' ' || valueEnd[-1] == '\t'))
          --valueEnd;
        *valueEnd = '\0';

        std::string storedName(line);
        std::transform(
            storedName.begin(), storedName.end(), storedName.begin(),
            [](unsigned char c) { return static_cast<char>(tolower(c)); });
        _responseHeaders.push_back(Header{storedName, value});

        if (asciiEqualsIgnoreCase(line, "content-length")) {
          _contentLength = static_cast<size_t>(strtoul(value, nullptr, 10));
          _haveContentLength = true;
        } else if (asciiEqualsIgnoreCase(line, "content-range")) {
          unsigned long long rangeStart = 0;
          unsigned long long rangeEnd = 0;
          unsigned long long rangeTotal = 0;
          if (sscanf(value, "bytes %llu-%llu/%llu", &rangeStart, &rangeEnd,
                     &rangeTotal) == 3 &&
              rangeStart <= SIZE_MAX && rangeEnd <= SIZE_MAX &&
              rangeTotal <= SIZE_MAX && rangeStart <= rangeEnd &&
              rangeEnd < rangeTotal) {
            _contentRangeStart = static_cast<size_t>(rangeStart);
            _contentRangeEnd = static_cast<size_t>(rangeEnd);
            _contentRangeTotal = static_cast<size_t>(rangeTotal);
            _haveContentRange = true;
          }
        } else if (asciiEqualsIgnoreCase(line, "transfer-encoding")) {
          transferEncodingPresent = true;
          transferEncodingChunked = asciiContainsIgnoreCase(value, "chunked");
          transferEncodingIdentity = asciiEqualsIgnoreCase(value, "identity");
        } else if (asciiEqualsIgnoreCase(line, "connection")) {
          if (asciiContainsIgnoreCase(value, "close"))
            keepAlive = false;
          else if (asciiContainsIgnoreCase(value, "keep-alive"))
            keepAlive = true;
        } else if (asciiEqualsIgnoreCase(line, "location") &&
                   !storeLocation(value)) {
          closeConnection();
          return -1;
        }
      }
      if (_aborted) {
        closeConnection();
        return -1;
      }

      // A close-delimited body (no framing) ends WITH the connection, so it can
      // never leave a reusable socket behind.
      // A 3xx body that is about to be followed is protocol plumbing, not
      // payload: drain it (keeping the connection reusable for the next hop)
      // without touching the caller's sink.
      const bool discardBody =
          _followRedirects > 0 && isRedirectStatus(_status);
      const DataCallback discard = [](const uint8_t *, size_t) { return true; };
      const DataCallback &bodySink = discardBody ? discard : onData;
      _downloaded = 0;
      _reportProgress = !discardBody && static_cast<bool>(_progress);

      bool reusableFraming = true;
      if (transferEncodingChunked) {
        _bodyComplete = readChunked(*_conn, bodySink, shouldAbort);
      } else if (!transferEncodingPresent || transferEncodingIdentity) {
        if (_haveContentLength) {
          _bodyComplete =
              readFixed(*_conn, _contentLength, bodySink, shouldAbort);
        } else {
          _bodyComplete = readUntilClose(*_conn, bodySink, shouldAbort);
          reusableFraming = false;
        }
      } else {
        _bodyComplete = false;
      }

      // Reuse only a provably clean connection. An aborted/truncated body
      // leaves undrained bytes on the socket, and the next request would parse
      // leftover body data as its status line.
      if (!_reuse || !keepAlive || !_bodyComplete || !reusableFraming)
        closeConnection();
      return _status;
    }
    return -1;
  }

  const std::string &getString() const { return _body; }
  int getStatus() const { return _status; }
  int getSize() const { return static_cast<int>(_body.size()); }
  bool responseComplete() const { return _bodyComplete; }
  bool callbackAborted() const { return _callbackAborted; }
  bool aborted() const { return _aborted; }
  bool hasContentLength() const { return _haveContentLength; }
  size_t getContentLength() const { return _contentLength; }
  bool getContentRange(size_t &start, size_t &end, size_t &total) const {
    if (!_haveContentRange)
      return false;
    start = _contentRangeStart;
    end = _contentRangeEnd;
    total = _contentRangeTotal;
    return true;
  }

  const char *getHeader(const char *headerName) const {
    if (!headerName)
      return "";
    if (asciiEqualsIgnoreCase(headerName, "location") && _location)
      return _location.get();
    const auto match = std::find_if(
        _responseHeaders.begin(), _responseHeaders.end(),
        [headerName](const Header &header) {
          return asciiEqualsIgnoreCase(header.name.c_str(), headerName);
        });
    return match == _responseHeaders.end() ? "" : match->value.c_str();
  }

  std::string getHeader(const std::string &headerName) const {
    return getHeader(headerName.c_str());
  }

  // All response headers, in receive order, as (lowercased-name, value) pairs.
  // Order-preserving and duplicate-preserving so callers can see every
  // Set-Cookie (or other repeated header) rather than just the first.
  std::vector<std::pair<std::string, std::string>> getHeaders() const {
    std::vector<std::pair<std::string, std::string>> out;
    out.reserve(_responseHeaders.size());
    std::transform(_responseHeaders.begin(), _responseHeaders.end(),
                   std::back_inserter(out), [](const Header &header) {
                     return std::make_pair(header.name, header.value);
                   });
    return out;
  }

  static bool resolveUrl(const std::string &baseUrl,
                         const std::string &location, std::string &resolved) {
    if (location.find("://") != std::string::npos) {
      resolved = location;
      return true;
    }
    std::string scheme;
    std::string host;
    std::string path;
    uint16_t port = 0;
    if (!parseUrl(baseUrl, scheme, host, path, port))
      return false;
    const std::string authority = hostHeaderFor(scheme, host, port);
    if (!location.empty() && location[0] == '/') {
      resolved = scheme + "://" + authority + location;
      return true;
    }
    std::string parent = path;
    const size_t slash = parent.rfind('/');
    parent = slash == std::string::npos ? "/" : parent.substr(0, slash + 1);
    resolved = scheme + "://" + authority + parent + location;
    return true;
  }

  // True if the library was built with wolfSSL TLS 1.3 support enabled.
  static bool tls13Available() { return SecureClient::tls13Available(); }

private:
  struct Header {
    std::string name;
    std::string value;
  };

  static bool asciiEqualsIgnoreCase(const char *left, const char *right) {
    if (!left || !right)
      return false;
    while (*left && *right) {
      if (tolower(static_cast<unsigned char>(*left)) !=
          tolower(static_cast<unsigned char>(*right)))
        return false;
      ++left;
      ++right;
    }
    return *left == '\0' && *right == '\0';
  }

  static bool asciiContainsIgnoreCase(const char *text, const char *needle) {
    if (!text || !needle || !*needle)
      return false;
    for (; *text; ++text) {
      const char *haystackCursor = text;
      const char *needleCursor = needle;
      while (*haystackCursor && *needleCursor &&
             tolower(static_cast<unsigned char>(*haystackCursor)) ==
                 tolower(static_cast<unsigned char>(*needleCursor))) {
        ++haystackCursor;
        ++needleCursor;
      }
      if (*needleCursor == '\0')
        return true;
    }
    return false;
  }

  bool storeLocation(const char *value) {
    if (!value)
      return false;
    const size_t length = strlen(value);
    if (length > MAX_HEADER_LINE)
      return false;
    auto location =
        std::unique_ptr<char[]>(new (std::nothrow) char[length + 1]);
    if (!location)
      return false;
    memcpy(location.get(), value, length + 1);
    _location = std::move(location);
    return true;
  }

  static bool isRedirectStatus(int status) {
    return status == 301 || status == 302 || status == 303 || status == 307 ||
           status == 308;
  }

  static bool parseUrl(const std::string &url, std::string &scheme,
                       std::string &host, std::string &path, uint16_t &port) {
    const size_t schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos)
      return false;
    // URL schemes are case-insensitive (RFC 3986 §3.1): "HTTPS://..." from a
    // server's Location header or user input must parse like "https://...".
    scheme = url.substr(0, schemeEnd);
    std::transform(
        scheme.begin(), scheme.end(), scheme.begin(),
        [](unsigned char c) { return static_cast<char>(tolower(c)); });
    const size_t hostStart = schemeEnd + 3;
    const size_t pathStart = url.find('/', hostStart);
    const std::string hostPort =
        pathStart == std::string::npos
            ? url.substr(hostStart)
            : url.substr(hostStart, pathStart - hostStart);
    path = pathStart == std::string::npos ? "/" : url.substr(pathStart);
    const size_t portSep = hostPort.rfind(':');
    if (portSep != std::string::npos) {
      host = hostPort.substr(0, portSep);
      port = static_cast<uint16_t>(atoi(hostPort.substr(portSep + 1).c_str()));
    } else {
      host = hostPort;
      port = scheme == "https" ? 443 : 80;
    }
    return !host.empty() && (scheme == "http" || scheme == "https");
  }

  std::string hostHeader() const {
    return hostHeaderFor(_scheme, _host, _port);
  }

  static std::string hostHeaderFor(const std::string &scheme,
                                   const std::string &host, uint16_t port) {
    const uint16_t defaultPort = scheme == "https" ? 443 : 80;
    if (port == 0 || port == defaultPort)
      return host;
    return host + ":" + std::to_string(port);
  }

  // True when the kept-alive connection matches the target of the next request
  // and still looks alive. "Looks" is best-effort: the server may have closed
  // it already, which the send path handles with its one-shot retry.
  bool connectionMatches() const {
    return _conn && _conn->connected() && _connHttps == (_scheme == "https") &&
           _connHost == _host && _connPort == _port;
  }

  // Reuse the kept-alive connection when it matches, else (re)connect.
  bool ensureConnected() {
    if (connectionMatches())
      return true;
    closeConnection();
    if (_scheme == "https") {
      if (_insecure) {
        _secure.setInsecure();
      } else if (_rootCA) {
        _secure.setCACert(_rootCA);
      }
      _secure.setTimeout(_timeoutMs / 1000);
      if (!(_tls12Only ? _secure.connectTls12(_host.c_str(), _port)
                       : _secure.connect(_host.c_str(), _port))) {
        return false;
      }
      _conn = &_secure;
      _connHttps = true;
    } else {
      _plain.setTimeout(_timeoutMs / 1000);
      if (!_plain.connect(_host.c_str(), _port))
        return false;
      _conn = &_plain;
      _connHttps = false;
    }
    _connHost = _host;
    _connPort = _port;
    return true;
  }

  void closeConnection() {
    if (_conn) {
      _conn->stop();
      _conn = nullptr;
    }
    _connHost.clear();
    _connPort = 0;
    _connHttps = false;
  }

  // Request line + headers (+ body). Write results are checked: a stale
  // keep-alive socket often surfaces first as a failed write.
  bool writeRequest(const char *method, const uint8_t *payload,
                    size_t payloadLen) {
    std::string req = std::string(method) + " " + _path +
                      " HTTP/1.1\r\nHost: " + hostHeader() + "\r\n";
    req += "User-Agent: " + _userAgent + "\r\n";
    req += _reuse ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
    if (!_authUser.empty()) {
      const std::string creds = _authUser + ":" + _authPass;
      req += "Authorization: Basic " +
             std::string(base64::encode(creds.c_str()).c_str()) + "\r\n";
    }
    for (const std::string &h : _headers)
      req += h;
    if (payload && payloadLen)
      req += "Content-Length: " + std::to_string(payloadLen) + "\r\n";
    req += "\r\n";
    if (_conn->write(reinterpret_cast<const uint8_t *>(req.data()),
                     req.size()) != req.size())
      return false;
    if (payload && payloadLen &&
        _conn->write(payload, payloadLen) != payloadLen)
      return false;
    return true;
  }

  bool isAborted(const AbortCallback &shouldAbort) {
    if (shouldAbort && shouldAbort()) {
      _aborted = true;
      return true;
    }
    return false;
  }

  bool emitBody(const DataCallback &onData, const uint8_t *data, size_t len) {
    if (!onData(data, len)) {
      _callbackAborted = true;
      return false;
    }
    _downloaded += len;
    if (_reportProgress &&
        !_progress(_downloaded, _haveContentLength ? _contentLength : 0)) {
      _callbackAborted = true;
      return false;
    }
    return true;
  }

  // Reads one CRLF-terminated line (CR stripped) into a caller-owned fixed
  // buffer. Returns false on timeout or a closed connection with no pending
  // data. An over-long line is truncated at capacity-1 and the remainder is
  // drained to the line terminator, so parsing can continue with later
  // headers (GitHub 302 responses carry a ~3.6 KB Content-Security-Policy
  // header that used to abort the whole download). Callers must treat a full
  // buffer as possibly-truncated input. This path must not allocate: it runs
  bool readLine(Client &c, char *line, const size_t capacity,
                unsigned long deadline,
                const AbortCallback &shouldAbort = nullptr,
                bool *truncated = nullptr) {
    if (!line || capacity < 2)
      return false;
    if (truncated)
      *truncated = false;
    size_t length = 0;
    line[0] = '\0';
    while (static_cast<int32_t>(millis() - deadline) < 0) {
      if (isAborted(shouldAbort))
        return false;
      while (c.available() > 0) {
        const int ch = c.read();
        if (ch < 0)
          break;
        if (ch == '\n') {
          if (length > 0 && line[length - 1] == '\r')
            --length;
          line[length] = '\0';
          return true;
        }
        if (length + 1 >= capacity) {
          if (truncated)
            *truncated = true;
          // Over-long line: keep what fits and drain to the terminator so
          // subsequent headers are still parsed (see function comment).
          line[capacity - 1] = '\0';
          while (static_cast<int32_t>(millis() - deadline) < 0) {
            if (isAborted(shouldAbort))
              return false;
            while (c.available() > 0) {
              const int dc = c.read();
              if (dc == '\n')
                return true;
            }
            if (!c.connected() && c.available() == 0)
              return false;
            delay(1);
          }
          return false;
        }
        line[length++] = static_cast<char>(ch);
      }
      if (!c.connected() && c.available() == 0)
        return false;
      delay(1);
    }
    return false;
  }

  // Streams exactly `count` body bytes.
  bool readFixed(Client &c, size_t count, const DataCallback &onData,
                 const AbortCallback &shouldAbort = nullptr) {
    uint8_t buf[READ_CHUNK];
    size_t remaining = count;
    unsigned long deadline = millis() + _timeoutMs;
    while (remaining > 0) {
      if (isAborted(shouldAbort))
        return false;
      const size_t want = remaining < sizeof(buf) ? remaining : sizeof(buf);
      const int n = c.read(buf, want);
      if (n <= 0) {
        if (!c.connected() && c.available() == 0)
          return false;
        if (static_cast<int32_t>(millis() - deadline) >= 0)
          return false;
        delay(2);
        continue;
      }
      deadline = millis() + _timeoutMs;
      if (!emitBody(onData, buf, static_cast<size_t>(n)))
        return false;
      remaining -= static_cast<size_t>(n);
    }
    return true;
  }

  // Streams body bytes until the peer closes (Connection: close, no length).
  bool readUntilClose(Client &c, const DataCallback &onData,
                      const AbortCallback &shouldAbort = nullptr) {
    uint8_t buf[READ_CHUNK];
    unsigned long deadline = millis() + _timeoutMs;
    for (;;) {
      if (isAborted(shouldAbort))
        return false;
      const int n = c.read(buf, sizeof(buf));
      if (n <= 0) {
        if (!c.connected() && c.available() == 0)
          return true;
        if (static_cast<int32_t>(millis() - deadline) >= 0)
          return false;
        delay(2);
        continue;
      }
      deadline = millis() + _timeoutMs;
      if (!emitBody(onData, buf, static_cast<size_t>(n)))
        return false;
    }
  }

  // Decodes a chunked body. Stops at the zero-size chunk and drains trailers.
  bool readChunked(Client &c, const DataCallback &onData,
                   const AbortCallback &shouldAbort = nullptr) {
    char line[MAX_CHUNK_LINE + 1];
    for (;;) {
      if (isAborted(shouldAbort))
        return false;
      if (!readLine(c, line, sizeof(line), millis() + _timeoutMs, shouldAbort))
        return false;
      if (char *extension = strchr(line, ';'))
        *extension = '\0';
      char *parseEnd = nullptr;
      const unsigned long size = strtoul(line, &parseEnd, 16);
      if (parseEnd == line || *parseEnd != '\0')
        return false;
      if (size == 0) {
        char trailer[MAX_HEADER_LINE + 1];
        size_t trailerCount = 0;
        for (;;) {
          if (!readLine(c, trailer, sizeof(trailer), millis() + _timeoutMs,
                        shouldAbort))
            return false;
          if (trailer[0] == '\0')
            return !_aborted;
          if (++trailerCount > MAX_RESPONSE_HEADERS)
            return false;
        }
      }
      if (!readFixed(c, size, onData, shouldAbort))
        return false;
      if (!readLine(c, line, sizeof(line), millis() + _timeoutMs,
                    shouldAbort) ||
          line[0] != '\0') {
        return false; // consume trailing CRLF
      }
    }
  }

  // Body read buffer. 2 KB drains wolfSSL's decrypted TLS records in few
  // enough read() calls to keep large downloads moving: at 512 B a consuming
  // firmware measured ~30 KB/s and slow CDNs (Cloudflare) dropped the
  // connection mid-stream; 2 KB removed the stall. Stack-allocated in the
  // body readers, so kept modest.
  static constexpr size_t READ_CHUNK = 2048;
  static constexpr size_t MAX_HEADER_LINE = 1024;
  static constexpr size_t MAX_CHUNK_LINE = 64;
  static constexpr size_t MAX_RESPONSE_HEADERS = 64;

  // Kept-alive connection state. _conn points at _secure or _plain while a
  // connection is held open, and null otherwise.
  WiFiClient _plain;
  SecureClient _secure;
  Client *_conn = nullptr;
  std::string _connHost;
  uint16_t _connPort = 0;
  bool _connHttps = false;
  bool _reuse = true;
  bool _tls12Only = false;

  std::string _scheme;
  std::string _host;
  std::string _path;
  std::string _body;
  std::vector<Header> _responseHeaders;
  std::unique_ptr<char[]> _location;
  uint16_t _port = 0;
  int _status = 0;
  size_t _contentLength = 0;
  const char *_rootCA = nullptr;
  std::string _userAgent = "FreeInk-ESP32";
  std::string _authUser;
  std::string _authPass;
  bool _insecure = false;
  int _followRedirects = 0;
  bool _allowRedirectDowngrade = false;
  ProgressCallback _progress;
  size_t _downloaded = 0;
  bool _reportProgress = false;
  bool _haveContentLength = false;
  size_t _contentRangeStart = 0;
  size_t _contentRangeEnd = 0;
  size_t _contentRangeTotal = 0;
  bool _haveContentRange = false;
  bool _bodyComplete = false;
  bool _callbackAborted = false;
  bool _aborted = false;
  uint32_t _timeoutMs = 15000;
  std::vector<std::string> _headers;
};

} // namespace freeink
