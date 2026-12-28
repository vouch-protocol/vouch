// delegate with a * in the resource, against test-vectors/grant-star. Build and
// run from this folder:
//   make test_grant_star && LD_LIBRARY_PATH=../lib ./test_grant_star
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

#include "vouch.hpp"

static int failures = 0;

static void check(bool ok, const std::string& what) {
  if (ok) return;
  std::printf("FAIL: %s\n", what.c_str());
  failures++;
}

int main() {
  unsetenv("VOUCH_GRANT");
  std::ifstream in("../../../test-vectors/grant-star/vector.json", std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  const vouch::detail::Json vector = vouch::detail::Json::parse(text.str());

  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const std::string to = vouch::AgentIdentity::create().did();
  int refused = 0;
  int granted = 0;
  for (const auto& one : vector.at("cases").as_list()) {
    const std::string resource = one.at("resource").as_text();
    const auto& expect = one.at("expect");
    const vouch::detail::Json* error = expect.find("error");
    try {
      const std::string made = agent.delegate(to, "read", "files", resource);
      if (error != nullptr) {
        check(false, resource + ": a grant was made");
        continue;
      }
      const vouch::detail::Json grant = vouch::detail::Json::parse(made);
      check(grant.at("credentialSubject").at("intent").at("resource").as_text() == resource,
            resource + ": the grant names another resource");
      granted++;
    } catch (const vouch::VouchError& thrown) {
      if (error == nullptr) {
        check(false, resource + ": " + thrown.what());
        continue;
      }
      // The C ABI puts the core's error kind, "json error: ", in front.
      const std::string said = thrown.what();
      const std::string words = error->as_text();
      check(said.size() >= words.size() && said.compare(said.size() - words.size(), words.size(), words) == 0,
            resource + ": " + said);
      refused++;
    }
  }
  check(refused > 0 && granted > 0, "the vector has refusing and granting cases");
  if (failures == 0) std::printf("grant star: %d refused, %d granted, all as the vector says\n", refused, granted);
  return failures == 0 ? 0 : 1;
}
