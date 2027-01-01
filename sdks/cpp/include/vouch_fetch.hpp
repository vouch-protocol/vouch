// Get DID documents, did:webvh logs and status lists from the web safely.
//
// The core decides the rules: https only, public addresses only, one look-up
// whose addresses are all checked, no proxy, no redirect, one deadline and a
// size limit. This header makes the connection.
//
// https does not work by itself. The C++ standard library has no TLS, and this
// SDK adds no library for it. You give Network::tls a function that runs TLS
// over an open connection and checks the certificate for the host name, with
// the TLS library your program already uses. Without it, every safe fetch and
// every https sidecar address is refused.
//
//   vouch::Network network;
//   network.tls = my_tls;  // your TLS client
//   std::string list = vouch::safe_fetch_json("https://example.com/status/1", network);
//
// The system's name look-up and TCP use POSIX sockets, so this header is for
// POSIX systems (Linux, macOS, BSD). Build with -pthread.

#ifndef VOUCH_FETCH_HPP
#define VOUCH_FETCH_HPP

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <future>
#include <thread>

#include "vouch.hpp"

namespace vouch {

// One open connection. The system's TCP is one, and a TLS function gives
// back another that reads and writes through it.
class Connection {
 public:
  virtual ~Connection() = default;
  // Gives at most `size` bytes, or 0 when the other side has finished. Throws
  // on a failure.
  virtual std::size_t read(char* into, std::size_t size) = 0;
  // Sends all of the bytes. Throws on a failure.
  virtual void write(const char* bytes, std::size_t size) = 0;
  // The socket, for a TLS library. -1 when there is none.
  virtual int fd() const { return -1; }
  // Called from another thread when the time is up: make a read or a write
  // that is waiting give up. A connection of your own that can wait must do
  // this, or give up by itself in the time Network::connect was given.
  virtual void shutdown() noexcept {}
};

// How names are looked up and connections are made. A function left empty uses
// the system's, except tls: without it every https fetch is refused.
struct Network {
  // The addresses `host` stands for. It runs on its own thread, so it may
  // still be running after a call gave up on it.
  std::function<std::vector<std::string>(const std::string& host, std::uint16_t port)> resolve;
  // Opens a connection. It is given an address that has passed the checks.
  std::function<std::shared_ptr<Connection>(const std::string& address, std::uint16_t port,
                                            std::chrono::milliseconds timeout)>
      connect;
  // Wraps a connection in TLS, checking the certificate for the host name.
  std::function<std::shared_ptr<Connection>(std::shared_ptr<Connection> connection,
                                            const std::string& host)>
      tls;
};

namespace detail {

using Deadline = std::chrono::steady_clock::time_point;

inline const char* too_slow() { return "it did not answer in time"; }

// The time that is left, or a VouchError when there is none.
inline std::chrono::milliseconds time_left(Deadline deadline) {
  const auto left = deadline - std::chrono::steady_clock::now();
  if (left <= Deadline::duration::zero()) throw VouchError(too_slow());
  // Rounded up, so that a last part of a millisecond is not no time at all.
  return std::chrono::duration_cast<std::chrono::milliseconds>(left) + std::chrono::milliseconds(1);
}

// One rule of the core, as its answer.
inline Json net_rule(const Json& request, char* (*rules)(const char*, char**) = vouch_identity_rules) {
  char* err = nullptr;
  const std::string out = take(rules(cstr(request.dump()), &err), err);
  try {
    return Json::parse(out);
  } catch (const JsonError&) {
    throw VouchError("the core gave an answer that cannot be read");
  }
}

// Standard base64, as the core writes it.
inline std::string net_base64_decode(const std::string& text) {
  std::string out;
  out.reserve(text.size() / 4 * 3);
  std::uint32_t bits = 0;
  int held = 0;
  for (const char c : text) {
    int value;
    if (c >= 'A' && c <= 'Z') {
      value = c - 'A';
    } else if (c >= 'a' && c <= 'z') {
      value = c - 'a' + 26;
    } else if (c >= '0' && c <= '9') {
      value = c - '0' + 52;
    } else if (c == '+') {
      value = 62;
    } else if (c == '/') {
      value = 63;
    } else if (c == '=') {
      break;
    } else {
      throw VouchError("the core gave bytes that cannot be read");
    }
    bits = (bits << 6) | static_cast<std::uint32_t>(value);
    held += 6;
    if (held >= 8) {
      held -= 8;
      out.push_back(static_cast<char>((bits >> held) & 0xff));
    }
  }
  return out;
}

class SocketConnection : public Connection {
 public:
  explicit SocketConnection(int fd) : fd_(fd) {}
  SocketConnection(const SocketConnection&) = delete;
  SocketConnection& operator=(const SocketConnection&) = delete;
  ~SocketConnection() override { ::close(fd_); }

  std::size_t read(char* into, std::size_t size) override {
    for (;;) {
      const ssize_t got = ::recv(fd_, into, size, 0);
      if (got >= 0) return static_cast<std::size_t>(got);
      if (errno != EINTR) fail();
    }
  }

  void write(const char* bytes, std::size_t size) override {
#if defined(MSG_NOSIGNAL)
    const int flags = MSG_NOSIGNAL;  // a closed connection is an error, not a signal
#else
    const int flags = 0;
#endif
    while (size > 0) {
      const ssize_t sent = ::send(fd_, bytes, size, flags);
      if (sent < 0) {
        if (errno == EINTR) continue;
        fail();
      }
      bytes += sent;
      size -= static_cast<std::size_t>(sent);
    }
  }

  int fd() const override { return fd_; }
  void shutdown() noexcept override { ::shutdown(fd_, SHUT_RDWR); }

 private:
  [[noreturn]] static void fail() {
    if (errno == EAGAIN || errno == EWOULDBLOCK) throw VouchError(too_slow());
    throw VouchError(std::string("the connection failed: ") + std::strerror(errno));
  }

  int fd_;
};

// True when the text is one IP address, which needs no look-up.
inline bool is_address(const std::string& host) {
  unsigned char out[sizeof(struct in6_addr)];
  if (host.find('\0') != std::string::npos) return false;
  return ::inet_pton(AF_INET, host.c_str(), out) == 1 || ::inet_pton(AF_INET6, host.c_str(), out) == 1;
}

inline std::vector<std::string> system_resolve(const std::string& host) {
  struct addrinfo hints {};
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo* found = nullptr;
  const int failed = ::getaddrinfo(host.c_str(), nullptr, &hints, &found);
  if (failed != 0) throw VouchError(::gai_strerror(failed));
  const std::unique_ptr<struct addrinfo, void (*)(struct addrinfo*)> owned(found, ::freeaddrinfo);
  std::vector<std::string> out;
  for (const struct addrinfo* at = found; at != nullptr; at = at->ai_next) {
    const void* address = nullptr;
    if (at->ai_family == AF_INET) {
      address = &reinterpret_cast<const struct sockaddr_in*>(at->ai_addr)->sin_addr;
    } else if (at->ai_family == AF_INET6) {
      address = &reinterpret_cast<const struct sockaddr_in6*>(at->ai_addr)->sin6_addr;
    } else {
      continue;
    }
    char text[INET6_ADDRSTRLEN];
    if (::inet_ntop(at->ai_family, address, text, sizeof text) != nullptr) out.emplace_back(text);
  }
  return out;
}

// Connects to an address, never to a name.
inline std::shared_ptr<Connection> system_connect(const std::string& address, std::uint16_t port,
                                                  std::chrono::milliseconds timeout) {
  struct sockaddr_storage where {};
  socklen_t size = 0;
  auto* four = reinterpret_cast<struct sockaddr_in*>(&where);
  auto* six = reinterpret_cast<struct sockaddr_in6*>(&where);
  if (::inet_pton(AF_INET, address.c_str(), &four->sin_addr) == 1) {
    four->sin_family = AF_INET;
    four->sin_port = htons(port);
    size = sizeof *four;
  } else if (::inet_pton(AF_INET6, address.c_str(), &six->sin6_addr) == 1) {
    six->sin6_family = AF_INET6;
    six->sin6_port = htons(port);
    size = sizeof *six;
  } else {
    throw VouchError("that is not an IP address");
  }
  const int fd = ::socket(where.ss_family, SOCK_STREAM, 0);
  if (fd < 0) throw VouchError(std::string("no socket: ") + std::strerror(errno));
  auto connection = std::make_shared<SocketConnection>(fd);  // closes it on every way out
  const auto failed = [](int why) {
    return VouchError(std::string("cannot connect: ") + std::strerror(why));
  };
  ::fcntl(fd, F_SETFD, FD_CLOEXEC);
#if defined(SO_NOSIGPIPE)
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) throw failed(errno);
  const Deadline deadline = std::chrono::steady_clock::now() + timeout;
  if (::connect(fd, reinterpret_cast<const struct sockaddr*>(&where), size) != 0) {
    if (errno != EINPROGRESS && errno != EINTR) throw failed(errno);
    struct pollfd waited {fd, POLLOUT, 0};
    for (;;) {
      const auto left = std::min<long long>(time_left(deadline).count(), 1000000000);
      const int ready = ::poll(&waited, 1, static_cast<int>(left));
      if (ready > 0) break;
      if (ready < 0 && errno != EINTR) throw failed(errno);
    }
    int why = 0;
    socklen_t length = sizeof why;
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &why, &length) != 0) throw failed(errno);
    if (why != 0) throw failed(why);
  }
  if (::fcntl(fd, F_SETFL, flags) < 0) throw failed(errno);
  struct timeval most {};
  most.tv_sec = static_cast<time_t>(timeout.count() / 1000);
  most.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
  if (most.tv_sec == 0 && most.tv_usec == 0) most.tv_usec = 1000;
  if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most) != 0 ||
      ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most) != 0) {
    throw failed(errno);
  }
  return connection;
}

// Shuts the connection when the time is up, whatever the TLS function or the
// server does.
class Watchdog {
 public:
  Watchdog(std::shared_ptr<Connection> connection, Deadline deadline)
      : thread_([this, connection = std::move(connection), deadline] {
          std::unique_lock<std::mutex> held(lock_);
          if (!ended_.wait_until(held, deadline, [this] { return done_; })) connection->shutdown();
        }) {}
  Watchdog(const Watchdog&) = delete;
  Watchdog& operator=(const Watchdog&) = delete;
  ~Watchdog() {
    {
      const std::lock_guard<std::mutex> held(lock_);
      done_ = true;
    }
    ended_.notify_all();
    thread_.join();
  }

 private:
  std::mutex lock_;
  std::condition_variable ended_;
  bool done_ = false;
  std::thread thread_;  // last, so that what it uses is there first
};

// A connection with its watchdog. The members end last to first: the TLS
// connection may still write while it closes, so it goes while the watch is on.
struct Watched {
  std::unique_ptr<Watchdog> watch;
  std::shared_ptr<Connection> stream;
};

// The addresses `host` stands for, by the deadline.
inline std::vector<std::string> net_addresses(const Network& network, const std::string& host,
                                              std::uint16_t port, Deadline deadline) {
  time_left(deadline);
  auto promise = std::make_shared<std::promise<std::vector<std::string>>>();
  std::future<std::vector<std::string>> found = promise->get_future();
  // The look-up has no time limit of its own, so it runs on a thread.
  std::thread([promise, run = network.resolve, host, port] {
    try {
      promise->set_value(run ? run(host, port) : system_resolve(host));
    } catch (...) {
      promise->set_exception(std::current_exception());
    }
  }).detach();
  if (found.wait_until(deadline) != std::future_status::ready) throw VouchError(too_slow());
  try {
    return found.get();
  } catch (const std::exception& e) {
    throw VouchError(std::string("the host could not be resolved: ") + e.what());
  }
}

// Connect to the first of `addresses` that answers, then TLS when asked.
inline Watched net_open(const Network& network, const std::vector<std::string>& addresses,
                        std::uint16_t port, const std::string& host, bool tls, Deadline deadline) {
  if (tls && !network.tls) throw VouchError("https needs a TLS function: give one with Network::tls");
  std::string last = "no address was found";
  for (const std::string& address : addresses) {
    const std::chrono::milliseconds time = time_left(deadline);
    std::shared_ptr<Connection> tcp;
    try {
      tcp = network.connect ? network.connect(address, port, time) : system_connect(address, port, time);
      if (!tcp) throw VouchError("the connect function gave no connection");
    } catch (const std::exception& e) {
      last = e.what();
      continue;
    }
    time_left(deadline);
    Watched out{std::make_unique<Watchdog>(tcp, deadline), tcp};
    if (tls) {
      out.stream = network.tls(std::move(tcp), host);
      if (!out.stream) throw VouchError("the TLS function gave no connection");
    }
    return out;
  }
  throw VouchError(last);
}

// What an answer was, or why it is refused. `status` is set when the server
// answered with one that is refused.
struct Answer {
  bool got = false;
  std::string text;  // the body, or why it is refused
  int status = 0;
  bool unusable = false;  // the server answered, and it is no document or log
};

// Send `request` and read the answer, which the core reads as it comes.
inline Answer net_exchange(Connection& stream, const std::string& request, const char* kind,
                           Deadline deadline) {
  // After the time is up, whatever a connection says means only that.
  const auto slow_or = [deadline](const auto& run) {
    try {
      return run();
    } catch (const std::exception&) {
      time_left(deadline);
      throw;
    }
  };
  slow_or([&] {
    stream.write(request.data(), request.size());
    return 0;
  });
  std::vector<std::uint8_t> bytes;
  std::vector<char> buffer(65536);
  std::size_t needed = 0;
  for (;;) {
    time_left(deadline);
    const std::size_t read = slow_or([&] { return stream.read(buffer.data(), buffer.size()); });
    if (read > buffer.size()) throw VouchError("the connection gave more than was asked for");
    // An end that came from shutting the connection is not the server's end.
    if (read == 0) time_left(deadline);
    bytes.insert(bytes.end(), buffer.data(), buffer.data() + read);
    if (read != 0 && bytes.size() < needed) continue;
    Json ask = Json::object();
    ask.set("fn", Json::text("httpAnswer"));
    ask.set("kind", Json::text(kind));
    ask.set("bytesB64", Json::text(base64_encode(bytes)));
    ask.set("ended", Json::boolean(read == 0));
    const Json answer = net_rule(ask);
    if (const Json* why = answer.find("refusal")) {
      const Json* status = answer.find("status");
      return {false, why->as_text(),
              status != nullptr && !status->is_null() ? static_cast<int>(status->as_number()) : 0,
              answer.find("unusable") != nullptr};
    }
    if (const Json* text = answer.find("text")) return {true, text->as_text(), 0, false};
    if (read == 0) throw VouchError("the answer ended early");
    // Never more than the core reads: it refuses past its own limit.
    const Json* more = answer.find("more");
    const double wanted = more != nullptr && !more->is_null() ? more->as_number() : 0;
    needed = bytes.size() + static_cast<std::size_t>(std::min(std::max(wanted, 0.0), 8388608.0));
  }
}

inline std::string net_fetch(const Json& request, const char* kind, const Network& network) {
  try {
    const Json at = net_rule(request);
    if (const Json* why = at.find("refusal")) throw VouchError(why->as_text());
    const std::string host = at.at("host").as_text();
    const auto port = static_cast<std::uint16_t>(at.at("port").as_number());
    if (!network.tls) throw VouchError("https needs a TLS function: give one with Network::tls");
    const Deadline deadline = std::chrono::steady_clock::now() +
                              std::chrono::seconds(static_cast<long long>(at.at("seconds").as_number()));
    const std::vector<std::string> found =
        is_address(host) ? std::vector<std::string>{host} : net_addresses(network, host, port, deadline);
    Json ips = Json::array();
    for (const std::string& ip : found) ips.push(Json::text(ip));
    Json check = Json::object();
    check.set("fn", Json::text("addresses"));
    check.set("ips", std::move(ips));
    const Json allowed = net_rule(check);
    if (const Json* why = allowed.find("refusal")) throw VouchError(why->as_text());
    const std::string bytes = net_base64_decode(at.at("request").as_text());
    const Watched open = net_open(network, found, port, host, true, deadline);
    Answer answer = net_exchange(*open.stream, bytes, kind, deadline);
    if (answer.unusable) throw UnusableAnswer(answer.text);
    if (!answer.got) throw VouchError(answer.text);
    return std::move(answer.text);
  } catch (const VouchError&) {
    throw;
  } catch (const std::exception& e) {
    throw VouchError(e.what());  // from a function of your network, or not UTF-8
  }
}

inline std::string net_fetch_did(const char* kind, const std::string& did,
                                 const std::vector<std::string>& hosts, const Network& network) {
  try {
    Json list = Json::array();
    for (const std::string& host : hosts) list.push(Json::text(host));
    Json request = Json::object();
    request.set("fn", Json::text("fetchUrl"));
    request.set("kind", Json::text(kind));
    request.set("did", Json::text(did));
    request.set("hosts", std::move(list));
    return net_fetch(request, kind, network);
  } catch (const JsonError& e) {
    throw VouchError(e.what());
  }
}

}  // namespace detail

// The DID document of a did:web DID, as JSON text. `hosts`, when not empty,
// are the only hosts it may be fetched from. Throws VouchError.
inline std::string safe_fetch_did_document(const std::string& did,
                                           const std::vector<std::string>& hosts = {},
                                           const Network& network = Network()) {
  return detail::net_fetch_did("document", did, hosts, network);
}

// The log of a did:webvh DID, as text. Verify it before you use it.
inline std::string safe_fetch_did_log(const std::string& did, const std::vector<std::string>& hosts = {},
                                      const Network& network = Network()) {
  return detail::net_fetch_did("log", did, hosts, network);
}

// A JSON object at an https address, such as a status list, as text. At most
// 5 MiB.
inline std::string safe_fetch_json(const std::string& url, const Network& network = Network()) {
  try {
    detail::Json request = detail::Json::object();
    request.set("fn", detail::Json::text("fetchUrl"));
    request.set("kind", detail::Json::text("statusList"));
    request.set("url", detail::Json::text(url));
    return detail::net_fetch(request, "statusList", network);
  } catch (const JsonError& e) {
    throw VouchError(e.what());
  }
}

}  // namespace vouch

#endif  // VOUCH_FETCH_HPP
