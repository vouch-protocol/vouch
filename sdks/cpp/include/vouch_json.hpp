// A small, strict JSON writer and reader for the Vouch Protocol C++ layer. It
// needs only the standard library (C++17), so any header here can include it.

#ifndef VOUCH_JSON_HPP
#define VOUCH_JSON_HPP

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vouch {

// A text is not JSON, or not UTF-8, or does not hold what it should.
class JsonError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

namespace detail {

// True when the bytes are UTF-8 text, by the strict rules: no long forms, no
// halves of a surrogate pair, nothing above U+10FFFF.
inline bool is_utf8(const std::string& s) {
  size_t i = 0;
  while (i < s.size()) {
    const auto at = [&](size_t n) { return static_cast<unsigned char>(s[n]); };
    const unsigned char first = at(i);
    if (first < 0x80) {
      i++;
      continue;
    }
    size_t more;
    unsigned char low = 0x80, high = 0xbf;  // what the second byte may be
    if (first >= 0xc2 && first <= 0xdf) {
      more = 1;
    } else if (first >= 0xe0 && first <= 0xef) {
      more = 2;
      if (first == 0xe0) low = 0xa0;
      if (first == 0xed) high = 0x9f;
    } else if (first >= 0xf0 && first <= 0xf4) {
      more = 3;
      if (first == 0xf0) low = 0x90;
      if (first == 0xf4) high = 0x8f;
    } else {
      return false;
    }
    if (s.size() - i <= more) return false;
    if (at(i + 1) < low || at(i + 1) > high) return false;
    for (size_t n = 2; n <= more; n++) {
      if (at(i + n) < 0x80 || at(i + n) > 0xbf) return false;
    }
    i += more + 1;
  }
  return true;
}

// One JSON value. Every request to the core is built from these and written
// out in one place, so no text from a caller can end a string or add a member.
// Reading is strict: one value, UTF-8, no name twice in an object, and at most
// 128 levels deep, which is what the core reads. A number keeps the digits it
// came with.
class Json {
 public:
  static constexpr int kMaxDepth = 128;

  Json() = default;  // null

  static Json text(std::string value) {
    if (!is_utf8(value)) throw JsonError("json: the text is not UTF-8");
    return Json(Kind::kString, std::move(value));
  }
  static Json text_or_null(const std::string& value) { return value.empty() ? Json() : text(value); }
  static Json boolean(bool value) { return Json(Kind::kBoolean, value ? "true" : "false"); }
  static Json number(double value) {
    if (!std::isfinite(value)) throw JsonError("json: not a finite number");
    std::ostringstream out;
    out.imbue(std::locale::classic());  // never a decimal comma
    out << std::setprecision(17) << value;
    return Json(Kind::kNumber, out.str());
  }
  static Json integer(int64_t value) { return Json(Kind::kNumber, std::to_string(value)); }
  static Json array() { return Json(Kind::kArray, ""); }
  static Json object() { return Json(Kind::kObject, ""); }
  static Json parse(const std::string& source, int max_depth = kMaxDepth) {
    return Reader(source, max_depth).whole();
  }

  bool is_null() const { return kind_ == Kind::kNull; }
  bool is_text() const { return kind_ == Kind::kString; }
  bool is_boolean() const { return kind_ == Kind::kBoolean; }
  bool is_number() const { return kind_ == Kind::kNumber; }
  bool is_list() const { return kind_ == Kind::kArray; }
  bool is_object() const { return kind_ == Kind::kObject; }
  // A number's digits, exactly as they were written.
  const std::string& number_text() const { return need(Kind::kNumber).text_; }

  // The value as one kind of JSON. Any other kind is an error, never a guess.
  bool as_boolean() const { return need(Kind::kBoolean).text_ == "true"; }
  const std::string& as_text() const { return need(Kind::kString).text_; }
  std::string as_text_or_empty() const { return is_null() ? std::string() : as_text(); }
  const std::vector<Json>& as_list() const { return need(Kind::kArray).items_; }
  double as_number() const {
    std::istringstream in(need(Kind::kNumber).text_);
    in.imbue(std::locale::classic());
    double value = 0;
    if (!(in >> value) || !std::isfinite(value)) throw JsonError("json: not a finite number");
    return value;
  }

  // An object's member, or null when it has none by that name.
  const Json* find(const std::string& name) const {
    need(Kind::kObject);
    for (size_t i = 0; i < names_.size(); i++) {
      if (names_[i] == name) return &items_[i];
    }
    return nullptr;
  }
  const Json& at(const std::string& name) const {
    const Json* found = find(name);
    if (found == nullptr) throw JsonError("json: a member is missing");
    return *found;
  }
  const std::vector<std::string>& names() const { return need(Kind::kObject).names_; }

  Json& set(const std::string& name, Json value) {
    if (Json* found = const_cast<Json*>(find(name))) {
      *found = std::move(value);
      return *found;
    }
    names_.push_back(text(name).text_);
    items_.push_back(std::move(value));
    return items_.back();
  }
  Json& push(Json value) {
    need(Kind::kArray);
    items_.push_back(std::move(value));
    return items_.back();
  }

  std::string dump() const {
    std::string out;
    write(out);
    return out;
  }

  // Overwrites every text this value holds with zero bytes: for a request
  // that carried a secret, once it was sent.
  void wipe() {
    std::fill(text_.begin(), text_.end(), '\0');
    for (Json& item : items_) item.wipe();
  }

 private:
  enum class Kind { kNull, kBoolean, kNumber, kString, kArray, kObject };

  Json(Kind kind, std::string value) : kind_(kind), text_(std::move(value)) {}

  const Json& need(Kind kind) const {
    if (kind_ != kind) throw JsonError("json: a value is not of the kind it should be");
    return *this;
  }

  void write(std::string& out) const {
    switch (kind_) {
      case Kind::kNull:
        out += "null";
        break;
      case Kind::kBoolean:
      case Kind::kNumber:
        out += text_;
        break;
      case Kind::kString:
        write_text(out, text_);
        break;
      case Kind::kArray:
      case Kind::kObject: {
        const bool named = kind_ == Kind::kObject;
        out += named ? '{' : '[';
        for (size_t i = 0; i < items_.size(); i++) {
          if (i > 0) out += ',';
          if (named) {
            write_text(out, names_[i]);
            out += ':';
          }
          items_[i].write(out);
        }
        out += named ? '}' : ']';
        break;
      }
    }
  }
  // Every control character is written as an escape, the zero byte too, so the
  // text can go through a C string.
  static void write_text(std::string& out, const std::string& value) {
    out += '"';
    for (const char c : value) {
      const auto byte = static_cast<unsigned char>(c);
      if (byte < 0x20) {
        const char* hex = "0123456789abcdef";
        out += "\\u00";
        out += hex[byte >> 4];
        out += hex[byte & 0x0f];
      } else {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
      }
    }
    out += '"';
  }

  class Reader {
   public:
    Reader(const std::string& source, int max_depth) : s_(source), max_depth_(max_depth) {}

    Json whole() {
      if (!is_utf8(s_)) throw JsonError("json: the text is not UTF-8");
      Json out = value(0);
      space();
      if (i_ != s_.size()) bad();
      return out;
    }

   private:
    [[noreturn]] static void bad() { throw JsonError("json: not valid JSON"); }

    // The next character, or a zero byte at the end. JSON never holds a bare
    // zero byte, so the two cannot be mixed up.
    char peek() const { return i_ < s_.size() ? s_[i_] : '\0'; }
    char next() {
      if (i_ >= s_.size()) bad();
      return s_[i_++];
    }
    bool take(char c) {
      if (peek() != c) return false;
      i_++;
      return true;
    }
    void space() {
      while (take(' ') || take('\n') || take('\r') || take('\t')) {
      }
    }
    bool digit() const { return peek() >= '0' && peek() <= '9'; }

    Json value(int depth) {
      space();
      const char c = peek();
      if (c == '"') return Json(Kind::kString, string());
      if (c == '-' || digit()) return Json(Kind::kNumber, number());
      if (c == '{' || c == '[') {
        if (depth >= max_depth_) throw JsonError("json: nested too deeply");
        i_++;
        return c == '{' ? object(depth + 1) : array(depth + 1);
      }
      if (word("true")) return boolean(true);
      if (word("false")) return boolean(false);
      if (word("null")) return Json();
      bad();
    }

    bool word(const char* name) {
      const std::string expected(name);
      if (s_.compare(i_, expected.size(), expected) != 0) return false;
      i_ += expected.size();
      return true;
    }

    Json array(int depth) {
      Json out = Json::array();
      space();
      if (take(']')) return out;
      do {
        out.items_.push_back(value(depth));
        space();
      } while (take(','));
      if (!take(']')) bad();
      return out;
    }

    Json object(int depth) {
      Json out = Json::object();
      space();
      if (take('}')) return out;
      do {
        space();
        if (peek() != '"') bad();
        out.names_.push_back(string());
        space();
        if (!take(':')) bad();
        out.items_.push_back(value(depth));
        space();
      } while (take(','));
      if (!take('}')) bad();
      // A name given twice has two readings, so it has none here.
      std::vector<const std::string*> sorted;
      for (const std::string& name : out.names_) sorted.push_back(&name);
      std::sort(sorted.begin(), sorted.end(), [](auto* a, auto* b) { return *a < *b; });
      const auto twice = std::adjacent_find(sorted.begin(), sorted.end(),
                                            [](auto* a, auto* b) { return *a == *b; });
      if (twice != sorted.end()) throw JsonError("json: a name is given twice");
      return out;
    }

    std::string number() {
      const size_t start = i_;
      take('-');
      if (!take('0')) digits();
      if (take('.')) digits();
      if (take('e') || take('E')) {
        if (!take('+')) take('-');
        digits();
      }
      return s_.substr(start, i_ - start);
    }
    void digits() {
      if (!digit()) bad();
      while (digit()) i_++;
    }

    std::string string() {
      i_++;  // the opening quote
      std::string out;
      for (;;) {
        const char c = next();
        if (c == '"') return out;
        if (static_cast<unsigned char>(c) < 0x20) bad();
        if (c != '\\') {
          out += c;
          continue;
        }
        const char escape = next();
        switch (escape) {
          case '"':
          case '\\':
          case '/':
            out += escape;
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u':
            letter(out);
            break;
          default:
            bad();
        }
      }
    }

    uint32_t hex4() {
      uint32_t out = 0;
      for (int n = 0; n < 4; n++) {
        const char c = next();
        out <<= 4;
        if (c >= '0' && c <= '9') {
          out |= static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
          out |= static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
          out |= static_cast<uint32_t>(c - 'A' + 10);
        } else {
          bad();
        }
      }
      return out;
    }

    // What follows \u: one character, or two halves that make one.
    void letter(std::string& out) {
      uint32_t code = hex4();
      if (code >= 0xdc00 && code <= 0xdfff) bad();
      if (code >= 0xd800 && code <= 0xdbff) {
        if (next() != '\\' || next() != 'u') bad();
        const uint32_t second = hex4();
        if (second < 0xdc00 || second > 0xdfff) bad();
        code = 0x10000 + ((code - 0xd800) << 10) + (second - 0xdc00);
      }
      const auto put = [&](uint32_t byte) { out += static_cast<char>(byte); };
      if (code < 0x80) {
        put(code);
      } else if (code < 0x800) {
        put(0xc0 | (code >> 6));
        put(0x80 | (code & 0x3f));
      } else if (code < 0x10000) {
        put(0xe0 | (code >> 12));
        put(0x80 | ((code >> 6) & 0x3f));
        put(0x80 | (code & 0x3f));
      } else {
        put(0xf0 | (code >> 18));
        put(0x80 | ((code >> 12) & 0x3f));
        put(0x80 | ((code >> 6) & 0x3f));
        put(0x80 | (code & 0x3f));
      }
    }

    const std::string& s_;
    const int max_depth_;
    size_t i_ = 0;
  };

  Kind kind_ = Kind::kNull;
  std::string text_;                // a string, a number's digits, or true/false
  std::vector<Json> items_;         // a list's items, or an object's values
  std::vector<std::string> names_;  // an object's names, in the order given
};

}  // namespace detail
}  // namespace vouch

#endif  // VOUCH_JSON_HPP
