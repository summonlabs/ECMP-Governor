#include "ecmp/net.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
// ws2tcpip.h from the Windows SDK is the only source of the Code Analysis warning
// C6101 ("returning uninitialized memory '*Mtu'").  It is not reachable from
// first-party code, so the suppression is scoped to this external include alone;
// no first-party warning is suppressed anywhere.
#pragma warning(push)
#pragma warning(disable : 6101)
#include <ws2tcpip.h>
#pragma warning(pop)
#else
#error "ECMP Governor 1.0.0 transport is implemented for Windows"
#endif

#include "ecmp/bytes.hpp"
#include "ecmp/digest.hpp"

namespace ecmp {
namespace {

#ifdef _WIN32
struct WinsockGuard {
  WinsockGuard() {
    WSADATA data{};
    (void)WSAStartup(MAKEWORD(2, 2), &data);
  }
  ~WinsockGuard() { WSACleanup(); }
};

void ensure_winsock() {
  static WinsockGuard guard;
  (void)guard;
}

std::string socket_error_text(int code) {
  return "winsock error " + std::to_string(code);
}
#endif

constexpr std::uintptr_t kNoSocket = static_cast<std::uintptr_t>(~0ull);

// 0 means unlimited.
void set_receive_timeout(std::uintptr_t handle, std::uint32_t timeout_ms) {
  const DWORD timeout = timeout_ms;
  (void)::setsockopt(static_cast<SOCKET>(handle), SOL_SOCKET, SO_RCVTIMEO,
                     reinterpret_cast<const char*>(&timeout), sizeof(timeout));
}

}  // namespace

std::string_view to_string(ReceiveStatus status) noexcept {
  switch (status) {
    case ReceiveStatus::OK: return "OK";
    case ReceiveStatus::TIMEOUT: return "TIMEOUT";
    case ReceiveStatus::CLOSED: return "CLOSED";
    case ReceiveStatus::FAILURE: return "FAILURE";
  }
  return "UNKNOWN_RECEIVE_STATUS";
}

struct TcpConnection::Impl {
  // shutdown() comes from other threads: it must never reach a handle that the
  // owner has closed and the system has already given to somebody else.
  std::mutex closing;
  std::atomic<std::uintptr_t> socket{kNoSocket};
};

TcpConnection::TcpConnection() : impl_(std::make_shared<Impl>()) { ensure_winsock(); }

TcpConnection::~TcpConnection() { close(); }

TcpConnection::TcpConnection(TcpConnection&& other) noexcept : impl_(std::move(other.impl_)) {}

TcpConnection& TcpConnection::operator=(TcpConnection&& other) noexcept {
  if (this != &other) {
    close();
    impl_ = std::move(other.impl_);
  }
  return *this;
}

bool TcpConnection::valid() const noexcept {
  return impl_ && impl_->socket != kNoSocket;
}

bool TcpConnection::send_all(std::span<const std::uint8_t> bytes, std::string& error) {
  if (!valid()) {
    error = "connection is not open";
    return false;
  }
  std::size_t sent = 0;
  while (sent < bytes.size()) {
    const int result = ::send(static_cast<SOCKET>(impl_->socket.load()),
                              reinterpret_cast<const char*>(bytes.data() + sent),
                              static_cast<int>(bytes.size() - sent), 0);
    if (result == SOCKET_ERROR || result == 0) {
      error = socket_error_text(WSAGetLastError());
      return false;
    }
    sent += static_cast<std::size_t>(result);
  }
  return true;
}

ReceiveStatus TcpConnection::receive_exactly(std::span<std::uint8_t> out,
                                             std::uint32_t deadline_ms, std::string& error) {
  if (!valid()) {
    error = "connection is not open";
    return ReceiveStatus::FAILURE;
  }
  const std::uint64_t start = static_cast<std::uint64_t>(::GetTickCount64());
  std::size_t received = 0;
  while (received < out.size()) {
    if (deadline_ms > 0) {
      const std::uint64_t now = static_cast<std::uint64_t>(::GetTickCount64());
      const std::uint64_t elapsed = now - start;
      if (elapsed >= deadline_ms) {
        error = "peer did not complete the frame within the receive budget";
        return ReceiveStatus::TIMEOUT;
      }
      set_receive_timeout(impl_->socket, static_cast<std::uint32_t>(deadline_ms - elapsed));
    } else {
      set_receive_timeout(impl_->socket, 0);
    }
    const int result =
        ::recv(static_cast<SOCKET>(impl_->socket.load()),
               reinterpret_cast<char*>(out.data() + received),
               static_cast<int>(out.size() - received), 0);
    if (result == 0) {
      error = "peer closed the connection";
      return ReceiveStatus::CLOSED;
    }
    if (result == SOCKET_ERROR) {
      const int code = WSAGetLastError();
      if (code == WSAETIMEDOUT && deadline_ms > 0) {
        error = "peer did not complete the frame within the receive budget";
        return ReceiveStatus::TIMEOUT;
      }
      error = socket_error_text(code);
      return ReceiveStatus::FAILURE;
    }
    received += static_cast<std::size_t>(result);
  }
  return ReceiveStatus::OK;
}

ReceiveStatus TcpConnection::wait_for_data(std::string& error) {
  if (!valid()) {
    error = "connection is not open";
    return ReceiveStatus::FAILURE;
  }
  set_receive_timeout(impl_->socket, 0);
  char first = 0;
  const int result = ::recv(static_cast<SOCKET>(impl_->socket.load()), &first, 1, MSG_PEEK);
  if (result == 0) {
    error = "peer closed the connection";
    return ReceiveStatus::CLOSED;
  }
  if (result == SOCKET_ERROR) {
    error = socket_error_text(WSAGetLastError());
    return ReceiveStatus::FAILURE;
  }
  return ReceiveStatus::OK;
}

void TcpConnection::set_send_budget(std::uint32_t budget_ms) {
  if (!valid()) {
    return;
  }
  const DWORD budget = budget_ms;
  (void)::setsockopt(static_cast<SOCKET>(impl_->socket.load()), SOL_SOCKET, SO_SNDTIMEO,
                     reinterpret_cast<const char*>(&budget), sizeof(budget));
}

void TcpConnection::finish_sending() {
  if (!valid()) {
    return;
  }
  (void)::shutdown(static_cast<SOCKET>(impl_->socket.load()), SD_SEND);
}

void TcpConnection::shutdown() {
  if (!impl_) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->closing);
  const std::uintptr_t handle = impl_->socket;
  if (handle == kNoSocket) {
    return;
  }
  // shutdown() makes every later receive fail at once, but it does not wake a
  // receive that is already blocked on Windows: cancelling its I/O does.
  (void)::shutdown(static_cast<SOCKET>(handle), SD_BOTH);
  (void)::CancelIoEx(reinterpret_cast<HANDLE>(handle), nullptr);
}

void TcpConnection::close() {
  if (!impl_) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->closing);
  const std::uintptr_t handle = impl_->socket.exchange(kNoSocket);
  if (handle != kNoSocket) {
    (void)::closesocket(static_cast<SOCKET>(handle));
  }
}

std::uint16_t TcpConnection::local_port() const {
  if (!valid()) {
    return 0;
  }
  sockaddr_in address{};
  int length = sizeof(address);
  if (::getsockname(static_cast<SOCKET>(impl_->socket.load()),
                    reinterpret_cast<sockaddr*>(&address), &length) == SOCKET_ERROR) {
    return 0;
  }
  return ntohs(address.sin_port);
}

std::uint16_t TcpConnection::remote_port() const {
  if (!valid()) {
    return 0;
  }
  sockaddr_in address{};
  int length = sizeof(address);
  if (::getpeername(static_cast<SOCKET>(impl_->socket.load()),
                    reinterpret_cast<sockaddr*>(&address), &length) == SOCKET_ERROR) {
    return 0;
  }
  return ntohs(address.sin_port);
}

struct TcpListener::Impl {
  // Closed by whichever thread stops the service first, exactly once.
  std::atomic<std::uintptr_t> socket{kNoSocket};
  std::uint16_t port = 0;
};

TcpListener::TcpListener() : impl_(std::make_shared<Impl>()) { ensure_winsock(); }

TcpListener::~TcpListener() { close(); }

TcpListener::TcpListener(TcpListener&& other) noexcept : impl_(std::move(other.impl_)) {}

TcpListener& TcpListener::operator=(TcpListener&& other) noexcept {
  if (this != &other) {
    close();
    impl_ = std::move(other.impl_);
  }
  return *this;
}

std::optional<TcpListener> TcpListener::bind_loopback(std::uint16_t port, std::string& error) {
  ensure_winsock();
  TcpListener listener;
  const SOCKET raw = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (raw == INVALID_SOCKET) {
    error = socket_error_text(WSAGetLastError());
    return std::nullopt;
  }
  const BOOL exclusive = TRUE;
  (void)::setsockopt(raw, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                     reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  if (::bind(raw, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
    error = socket_error_text(WSAGetLastError());
    (void)::closesocket(raw);
    return std::nullopt;
  }
  if (::listen(raw, SOMAXCONN) == SOCKET_ERROR) {
    error = socket_error_text(WSAGetLastError());
    (void)::closesocket(raw);
    return std::nullopt;
  }
  sockaddr_in bound{};
  int length = sizeof(bound);
  if (::getsockname(raw, reinterpret_cast<sockaddr*>(&bound), &length) == SOCKET_ERROR) {
    error = socket_error_text(WSAGetLastError());
    (void)::closesocket(raw);
    return std::nullopt;
  }
  listener.impl_->socket = static_cast<std::uintptr_t>(raw);
  listener.impl_->port = ntohs(bound.sin_port);
  return listener;
}

bool TcpListener::valid() const noexcept {
  return impl_ && impl_->socket != kNoSocket;
}

std::uint16_t TcpListener::port() const { return impl_ ? impl_->port : 0; }

std::optional<TcpConnection> TcpListener::accept(std::string& error) {
  for (;;) {
    const std::uintptr_t listening = impl_ ? impl_->socket.load() : kNoSocket;
    if (listening == kNoSocket) {
      error = "listener is not open";
      return std::nullopt;
    }
    const SOCKET raw = ::accept(static_cast<SOCKET>(listening), nullptr, nullptr);
    if (raw == INVALID_SOCKET) {
      const int code = WSAGetLastError();
      // A peer that reset its connection before it was accepted says nothing about
      // the listener: the next peer is served.
      if (code == WSAECONNRESET) {
        continue;
      }
      error = socket_error_text(code);
      return std::nullopt;
    }
    TcpConnection connection;
    connection.impl_->socket = static_cast<std::uintptr_t>(raw);
    return connection;
  }
}

void TcpListener::close() {
  if (!impl_) {
    return;
  }
  const std::uintptr_t handle = impl_->socket.exchange(kNoSocket);
  if (handle != kNoSocket) {
    (void)::closesocket(static_cast<SOCKET>(handle));
  }
}

std::optional<TcpConnection> connect_loopback(std::uint16_t port, std::string& error) {
  ensure_winsock();
  const SOCKET raw = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (raw == INVALID_SOCKET) {
    error = socket_error_text(WSAGetLastError());
    return std::nullopt;
  }
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  if (::connect(raw, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
    error = socket_error_text(WSAGetLastError());
    (void)::closesocket(raw);
    return std::nullopt;
  }
  TcpConnection connection;
  connection.impl_->socket = static_cast<std::uintptr_t>(raw);
  return connection;
}

WireDefect read_frame(TcpConnection& connection, const GovernorLimits& limits,
                      std::uint32_t deadline_ms, Envelope& out, std::string& error) {
  const std::uint64_t start = static_cast<std::uint64_t>(::GetTickCount64());
  std::array<std::uint8_t, kWireHeaderBytes> header{};
  ReceiveStatus status = connection.receive_exactly(header, deadline_ms, error);
  if (status == ReceiveStatus::TIMEOUT) {
    return WireDefect::PEER_TIMEOUT;
  }
  if (status == ReceiveStatus::CLOSED) {
    return WireDefect::PEER_CLOSED;
  }
  if (status != ReceiveStatus::OK) {
    return WireDefect::TRUNCATED;
  }
  Decoder decoder(std::span<const std::uint8_t>(header.data(), header.size()),
                  limits.max_frame_bytes);
  std::array<std::uint8_t, 4> magic{};
  if (!decoder.raw(magic)) {
    return WireDefect::TRUNCATED;
  }
  if (magic[0] != 'E' || magic[1] != 'C' || magic[2] != 'M' || magic[3] != 'P') {
    return WireDefect::BAD_MAGIC;
  }
  std::uint16_t version = 0;
  std::uint16_t message = 0;
  std::uint32_t flags = 0;
  std::uint32_t payload_length = 0;
  if (!decoder.u16(version) || !decoder.u16(message) || !decoder.u32(flags) ||
      !decoder.u32(payload_length)) {
    return WireDefect::TRUNCATED;
  }
  if (version != kWireVersion) {
    return WireDefect::VERSION_MISMATCH;
  }
  if (!is_known_message(message)) {
    return WireDefect::UNKNOWN_MESSAGE;
  }
  if (payload_length > limits.max_frame_bytes) {
    return WireDefect::FRAME_TOO_LARGE;
  }
  std::vector<std::uint8_t> frame(kWireHeaderBytes + payload_length + kWireTagBytes);
  std::memcpy(frame.data(), header.data(), header.size());
  const std::size_t remaining = frame.size() - kWireHeaderBytes;
  // The rest of the frame gets what the header left of the budget, not a new one.
  std::uint32_t rest_ms = 0;
  if (deadline_ms > 0) {
    const std::uint64_t elapsed = static_cast<std::uint64_t>(::GetTickCount64()) - start;
    if (elapsed >= deadline_ms) {
      error = "peer did not complete the frame within the receive budget";
      return WireDefect::PEER_TIMEOUT;
    }
    rest_ms = static_cast<std::uint32_t>(deadline_ms - elapsed);
  }
  status = connection.receive_exactly(
      std::span<std::uint8_t>(frame.data() + kWireHeaderBytes, remaining), rest_ms, error);
  if (status == ReceiveStatus::TIMEOUT) {
    return WireDefect::PEER_TIMEOUT;
  }
  if (status == ReceiveStatus::CLOSED) {
    return WireDefect::PEER_CLOSED;
  }
  if (status != ReceiveStatus::OK) {
    return WireDefect::TRUNCATED;
  }
  return decode_frame(frame, limits, out);
}

bool write_frame(TcpConnection& connection, const Envelope& envelope, const GovernorLimits& limits,
                 std::string& error) {
  const std::vector<std::uint8_t> frame = encode_frame(envelope, limits);
  if (frame.empty()) {
    error = "frame exceeds the configured bound";
    return false;
  }
  return connection.send_all(frame, error);
}

}  // namespace ecmp
