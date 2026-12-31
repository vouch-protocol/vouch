// Copyright 2026 Ramprasad Gaddam. Licensed under the Apache License, Version 2.0.
//
// A did:key names only the agent's Ed25519 key. A policy pins each agent's
// ML-DSA key too, in trust.keys, because the guard asks for both proofs by
// default.
#pragma once

#include <string>
#include <vector>

#include "vouch.hpp"

// The trust.keys object for these agents, as JSON text.
inline std::string pinned_keys(const std::vector<const vouch::AgentIdentity*>& agents) {
  std::string out = "{";
  for (const vouch::AgentIdentity* agent : agents) {
    const std::string answer = vouch::detail::json_call(
        vouch_proof_rules, "{\"op\":\"multikeyEncode\",\"algorithm\":\"ML-DSA-44\",\"publicKey\":\"" +
                               agent->mldsa_public_key_b64() + "\"}");
    if (out.size() > 1) out += ",";
    out += "\"" + agent->did() + "\":{\"ed25519\":\"" + agent->did().substr(8) + "\",\"mldsa\":\"" +
           vouch::detail::json_member_string(answer, "multikey") + "\"}";
  }
  return out + "}";
}
