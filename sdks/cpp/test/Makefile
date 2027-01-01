# Build and run the C++ ergonomic-layer tests against the prebuilt core library.
CXX     ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17 -I../include
LDFLAGS ?= -L../lib -lvouch_core_uniffi

test_agent: test_agent.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_agent.cpp -o test_agent $(LDFLAGS)

test_robotics: test_robotics.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_robotics.cpp -o test_robotics $(LDFLAGS)

test_help: test_help.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_help.cpp -o test_help $(LDFLAGS)

# The guard, with every warning an error, and then with the checks for memory
# faults and for races.
GUARD_DEPS = test_guard.cpp pinned_keys.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
GUARD = $(CXX) $(CXXFLAGS) -Werror test_guard.cpp
# The check for races wants fixed addresses, which newer Linux kernels do not
# give by themselves.
FIXED ?= $(if $(shell command -v setarch),setarch -R)

test_guard: $(GUARD_DEPS)
	$(GUARD) -o $@ $(LDFLAGS) -ldl -pthread

test_guard_memory: $(GUARD_DEPS)
	$(GUARD) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ $(LDFLAGS) -ldl -pthread

test_guard_threads: $(GUARD_DEPS)
	$(GUARD) -O1 -g -fsanitize=thread -o $@ $(LDFLAGS) -ldl -pthread

guard: test_guard test_guard_memory test_guard_threads test_media
	LD_LIBRARY_PATH=../lib ./test_guard
	LD_LIBRARY_PATH=../lib ./test_guard_memory
	LD_LIBRARY_PATH=../lib $(FIXED) ./test_guard_threads
	LD_LIBRARY_PATH=../lib ./test_media

test_limits: test_limits.cpp ../include/vouch_limits.hpp ../include/vouch_pacing.hpp ../include/vouch_reputation.hpp ../include/vouch_governor.hpp ../include/vouch_audit.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_limits.cpp -o test_limits $(LDFLAGS)

# The limits again, with the checks for memory faults.
test_limits_memory: test_limits.cpp ../include/vouch_limits.hpp ../include/vouch_pacing.hpp ../include/vouch_reputation.hpp ../include/vouch_governor.hpp ../include/vouch_audit.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -pthread test_limits.cpp -o $@ $(LDFLAGS) -ldl

limits_memory: test_limits_memory
	LD_LIBRARY_PATH=../lib ./test_limits_memory

# Every pacing vector case, through the public functions.
test_pacing_rules: test_pacing_rules.cpp pacing_rule_calls.inc $(wildcard ../include/vouch_pacing*.hpp) ../include/vouch_limits.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror test_pacing_rules.cpp -o test_pacing_rules $(LDFLAGS)

test_trust: test_trust.cpp ../include/vouch_trust.hpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_trust.cpp -o test_trust $(LDFLAGS)

test_pq_default: test_pq_default.cpp ../include/vouch.hpp ../include/vouch_guard.hpp ../include/vouch_trust.hpp
	$(CXX) $(CXXFLAGS) -Werror -pthread test_pq_default.cpp -o test_pq_default $(LDFLAGS) -ldl

test_names: test_names.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_names.cpp -o test_names $(LDFLAGS)

test_request_parts: test_request_parts.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) -Werror test_request_parts.cpp -o test_request_parts $(LDFLAGS)

test_agent_verify: test_agent_verify.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) -pthread test_agent_verify.cpp -o test_agent_verify $(LDFLAGS)

# Checking an HTTP request, against the real core.
test_http_guard: test_http_guard.cpp ../include/vouch_http_guard.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_http_guard.cpp -o test_http_guard $(LDFLAGS)

# The same, under the address and undefined-behaviour sanitizers.
test_http_guard_memory: test_http_guard.cpp ../include/vouch_http_guard.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -pthread \
	  test_http_guard.cpp -o $@ $(LDFLAGS)

http_guard_memory: test_http_guard_memory
	LD_LIBRARY_PATH=../lib ./test_http_guard_memory

# Guard::revoke and the script functions, against the real core.
test_revoke: test_revoke.cpp pinned_keys.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_revoke.cpp -o test_revoke $(LDFLAGS)

# The guard's audit trail, against the real core.
test_guard_audit: test_guard_audit.cpp pinned_keys.hpp ../include/vouch_guard.hpp ../include/vouch_audit.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_guard_audit.cpp -o test_guard_audit $(LDFLAGS)

# Heartbeats: the shared vectors, the answers and the attacks.
test_heartbeat: test_heartbeat.cpp ../include/vouch_heartbeat.hpp ../include/vouch_trust.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_heartbeat.cpp -o test_heartbeat $(LDFLAGS)

test_robotics_names: test_robotics_names.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_robotics_names.cpp -o test_robotics_names $(LDFLAGS)

test_audit: test_audit.cpp ../include/vouch_audit.hpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) -Werror test_audit.cpp -o test_audit $(LDFLAGS)

# Replica identities, live authority co-signs and making a did:webvh log,
# with every warning an error, and then with the checks for memory faults.
REPLICA_DEPS = test_replica_cosign_webvh.cpp ../include/vouch.hpp ../include/vouch_live_cosign.hpp \
	../include/vouch_did_webvh.hpp ../include/vouch_trust.hpp ../include/vouch_core.h

test_replica_cosign_webvh: $(REPLICA_DEPS)
	$(CXX) $(CXXFLAGS) -Werror test_replica_cosign_webvh.cpp -o $@ $(LDFLAGS)

test_replica_cosign_webvh_memory: $(REPLICA_DEPS)
	$(CXX) $(CXXFLAGS) -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
	  test_replica_cosign_webvh.cpp -o $@ $(LDFLAGS)

replica_cosign_webvh_memory: test_replica_cosign_webvh_memory
	LD_LIBRARY_PATH=../lib ./test_replica_cosign_webvh_memory

test_fetch: test_fetch.cpp ../include/vouch_fetch.hpp ../include/vouch_sidecar.hpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) -Werror -pthread test_fetch.cpp -o test_fetch $(LDFLAGS)

test_media: test_media.cpp ../include/vouch_media.hpp ../include/vouch_trust.hpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_media.cpp -o test_media $(LDFLAGS)

test_calls: test_calls.cpp ../include/vouch_call.hpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_calls.cpp -o test_calls $(LDFLAGS)

# Job cards: the shared vectors and the guard's count, with every warning an
# error, and then with the checks for memory faults.
JOB_DEPS = test_job.cpp ../include/vouch_call.hpp ../include/vouch_job.hpp ../include/vouch_trust.hpp ../include/vouch_json.hpp ../include/vouch_guard.hpp ../include/vouch_governor.hpp ../include/vouch.hpp ../include/vouch_core.h

test_job: $(JOB_DEPS)
	$(CXX) $(CXXFLAGS) -Werror -pthread test_job.cpp -o $@ $(LDFLAGS)

test_job_memory: $(JOB_DEPS)
	$(CXX) $(CXXFLAGS) -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -pthread test_job.cpp -o $@ $(LDFLAGS)

job_memory: test_job_memory
	LD_LIBRARY_PATH=../lib ./test_job_memory

# Job passes and session proofs: the shared vectors and the guard.
# Guards on two servers count one card at a Python vitals service.
test_job_vitals: test_job_vitals.cpp ../include/vouch_job_vitals.hpp ../include/vouch_job.hpp ../include/vouch_guard.hpp ../include/vouch_fetch.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_job_vitals.cpp -o $@ $(LDFLAGS)

test_job_pass: test_job_pass.cpp ../include/vouch_job.hpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_job_pass.cpp -o $@ $(LDFLAGS)

# call_resource, the reasons, and the workload read from a certificate, with
# every warning an error.
test_guard_calls: test_guard_calls.cpp ../include/vouch_guard.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_guard_calls.cpp -o test_guard_calls $(LDFLAGS)

# The guard for a robot's tools (Gemini Robotics-ER 2), with every warning an
# error, against the shared vector in test-vectors/gemini-robotics.
test_robot_tools: test_robot_tools.cpp ../include/vouch_robot_tools.hpp ../include/vouch.hpp \
	../include/vouch_json.hpp ../include/vouch_replay.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_robot_tools.cpp -o $@ $(LDFLAGS)

test_grant_star: test_grant_star.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_grant_star.cpp -o test_grant_star $(LDFLAGS)

# Grants that name the agent's post-quantum keys, and the shared vector.
test_delegatee_keys: test_delegatee_keys.cpp pinned_keys.hpp ../include/vouch_guard.hpp ../include/vouch_job.hpp ../include/vouch.hpp ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_delegatee_keys.cpp -o $@ $(LDFLAGS)


# Signed records: both signatures, against the shared vectors.
test_record_proofs: test_record_proofs.cpp $(wildcard ../include/*.hpp) ../include/vouch_core.h
	$(CXX) $(CXXFLAGS) -Werror -pthread test_record_proofs.cpp -o $@ $(LDFLAGS)

run: test_record_proofs test_delegatee_keys test_job test_job_pass test_job_vitals test_grant_star test_fetch test_calls test_audit test_replica_cosign_webvh test_agent test_pq_default test_identity test_agent_verify test_request_parts test_robotics test_help test_names test_robotics_names test_guard test_trust test_media test_revoke test_guard_audit test_limits test_heartbeat test_pacing_rules test_robot_tools test_guard_calls test_http_guard
	LD_LIBRARY_PATH=../lib ./test_record_proofs
	LD_LIBRARY_PATH=../lib ./test_job
	LD_LIBRARY_PATH=../lib ./test_job_pass
	LD_LIBRARY_PATH=../lib ./test_job_vitals
	LD_LIBRARY_PATH=../lib ./test_grant_star
	LD_LIBRARY_PATH=../lib ./test_delegatee_keys
	LD_LIBRARY_PATH=../lib ./test_calls
	LD_LIBRARY_PATH=../lib ./test_fetch
	LD_LIBRARY_PATH=../lib ./test_audit
	LD_LIBRARY_PATH=../lib ./test_trust
	LD_LIBRARY_PATH=../lib ./test_agent
	LD_LIBRARY_PATH=../lib ./test_pq_default
	LD_LIBRARY_PATH=../lib ./test_identity
	LD_LIBRARY_PATH=../lib ./test_help
	LD_LIBRARY_PATH=../lib ./test_names
	LD_LIBRARY_PATH=../lib ./test_agent_verify
	LD_LIBRARY_PATH=../lib ./test_request_parts
	LD_LIBRARY_PATH=../lib ./test_robotics
	LD_LIBRARY_PATH=../lib ./test_guard
	LD_LIBRARY_PATH=../lib ./test_robotics_names
	LD_LIBRARY_PATH=../lib ./test_media
	LD_LIBRARY_PATH=../lib ./test_revoke
	LD_LIBRARY_PATH=../lib ./test_replica_cosign_webvh
	LD_LIBRARY_PATH=../lib ./test_guard_audit
	LD_LIBRARY_PATH=../lib ./test_limits
	LD_LIBRARY_PATH=../lib ./test_http_guard
	LD_LIBRARY_PATH=../lib ./test_heartbeat
	LD_LIBRARY_PATH=../lib ./test_guard_calls
	LD_LIBRARY_PATH=../lib ./test_pacing_rules
	LD_LIBRARY_PATH=../lib ./test_robot_tools

clean:
	rm -f test_record_proofs test_delegatee_keys test_job test_job_pass test_job_vitals test_job_memory test_grant_star test_fetch test_calls test_audit test_trust test_agent test_pq_default test_identity test_agent_verify test_request_parts test_robotics test_help test_names test_robotics_names test_guard test_guard_memory test_guard_threads test_media test_revoke test_replica_cosign_webvh test_replica_cosign_webvh_memory test_guard_audit test_limits test_limits_memory test_heartbeat test_pacing_rules test_robot_tools test_guard_calls test_http_guard test_http_guard_memory

.PHONY: run guard clean replica_cosign_webvh_memory limits_memory job_memory http_guard_memory

test_identity: test_identity.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_identity.cpp -o test_identity $(LDFLAGS)
