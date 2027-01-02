package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;

/**
 * The Java guard for Gemini Robotics-ER 2 tools plays the shared vectors
 * (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
 * replayed approvals, approvals for another call and a stop that arrives
 * while a person decides.
 */
class RobotToolsTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vector() throws Exception {
        Path p = Paths.get("").toAbsolutePath()
                .resolve(Paths.get("..", "..", "test-vectors", "gemini-robotics", "vector.json")).normalize();
        // A copy that can be changed, every number kept exact.
        return (Map<String, Object>) RobotTools.plain(
                JsonReader.parseStrict(new String(Files.readAllBytes(p), StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return (Map<String, Object>) v;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object v) {
        return (List<Object>) v;
    }

    private static Map<String, Object> obj(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private record Party(String did, byte[] seed, String seedB64, String pub, byte[] publicKey,
            String mldsaSecretB64, String mldsaPublicB64) {
        byte[] mldsaSecret() {
            return Base64.getDecoder().decode(mldsaSecretB64);
        }

        byte[] mldsaPublic() {
            return Base64.getDecoder().decode(mldsaPublicB64);
        }

        /** Both public keys, as a policy's trust.keys has them. */
        Map<String, Object> pin() {
            return obj("ed25519", pub, "mldsa", Multikey.encodeMldsaPublic(mldsaPublic()));
        }
    }

    private static String url(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static Party vectorParty(Map<String, Object> v, String name) {
        Map<String, Object> p = map(map(v.get("parties")).get(name));
        String seed = (String) p.get("seed");
        String did = (String) p.get("did");
        byte[] pub = DidKey.ed25519PublicFromDidKey(did);
        return new Party(did, Base64.getDecoder().decode(seed), seed, url(pub), pub,
                (String) p.get("mldsaSecretKey"), (String) p.get("mldsaPublicKey"));
    }

    /** A fresh did:web identity. */
    private static Party webParty(String domain) {
        Map<String, Object> made = JsonReader.objectStrict(Vouch.generateEd25519());
        String seed = (String) made.get("seed_b64");
        byte[] pub = Base64.getDecoder().decode((String) made.get("public_b64"));
        Map<String, Object> mldsa = JsonReader.objectStrict(Vouch.generateMldsa());
        return new Party("did:web:" + domain, Base64.getDecoder().decode(seed), seed, url(pub), pub,
                (String) mldsa.get("secret_b64"), (String) mldsa.get("public_b64"));
    }

    /** A person's signed answer to an approval request. */
    private static Object personApproval(Party who, String actionId, String robotDid, String decision) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Map<String, Object> p = obj("approverDid", who.did(), "actionId", actionId, "robotDid", robotDid,
                "decision", decision, "validFrom", now.toString(), "validUntil", now.plusSeconds(300).toString(),
                "mldsaSecretKey", who.mldsaSecretB64(), "mldsaPublicKey", who.mldsaPublicB64());
        return JsonReader.parseStrict(VouchRobotics.buildActionApproval(who.seedB64(), GuardNative.write(p)));
    }

    private static final class RanLog {
        private final List<String> names = new ArrayList<>();

        synchronized void add(String name) {
            names.add(name);
        }

        synchronized int count() {
            return names.size();
        }
    }

    private static List<RobotTool> vectorTools(Map<String, Object> v, RanLog ran) {
        return toolsKeeping(list(v.get("tools")), ran, null);
    }

    /**
     * The tools, each answering "<name> ran". Every call's signed order (a
     * hand-off tool has one, the others none) goes into {@code orders}.
     */
    private static List<RobotTool> toolsKeeping(List<Object> specs, RanLog ran, List<Map<String, Object>> orders) {
        List<RobotTool> tools = new ArrayList<>();
        for (Object s : specs) {
            Map<String, Object> spec = map(s);
            String name = (String) spec.get("name");
            tools.add(new RobotTool(spec, call -> {
                ran.add(name);
                if (orders != null) {
                    synchronized (orders) {
                        orders.add(call.order());
                    }
                }
                return name + " ran";
            }));
        }
        return tools;
    }

    /** Numbers compared as numbers: Python writes 0 and 0.0 differently. */
    private static boolean same(Object a, Object b) {
        if (a instanceof Number x && b instanceof Number y) {
            return x.doubleValue() == y.doubleValue();
        }
        if (a instanceof Map<?, ?> x && b instanceof Map<?, ?> y) {
            if (x.size() != y.size()) {
                return false;
            }
            for (Map.Entry<?, ?> e : x.entrySet()) {
                if (!y.containsKey(e.getKey()) || !same(e.getValue(), y.get(e.getKey()))) {
                    return false;
                }
            }
            return true;
        }
        if (a instanceof List<?> x && b instanceof List<?> y) {
            if (x.size() != y.size()) {
                return false;
            }
            for (int i = 0; i < x.size(); i++) {
                if (!same(x.get(i), y.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return java.util.Objects.equals(a, b);
    }

    private static double[] numbers(Object v) {
        List<Object> l = list(v);
        double[] out = new double[l.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = ((Number) l.get(i)).doubleValue();
        }
        return out;
    }

    private static String timeFree(String note) {
        int start = "already done at ".length();
        return note.substring(0, start) + "<time>" + note.substring(start + 20);
    }

    /**
     * A motor command as the vector writes it: point, forceN, speedMps and
     * nearHumans (each but point may be left out).
     */
    private static MotorCommand vectorMotorCommand(Object m, Party robot) {
        Map<String, Object> c = map(m);
        return new MotorCommand().point(numbers(c.get("point"))).robotKey(robot.pin())
                .forceN(c.get("forceN") instanceof Number f ? f.doubleValue() : null)
                .speedMps(c.get("speedMps") instanceof Number sp ? sp.doubleValue() : null)
                .nearHumans(c.get("nearHumans") instanceof Boolean nb ? nb : null);
    }

    /** Every step's answer, from the Java guard. */
    private static List<Object> playCase(Map<String, Object> v, Map<String, Object> c) {
        Party operator = vectorParty(v, "operator");
        Party robot = vectorParty(v, "robot");
        Party person = vectorParty(v, "person");
        Party stranger = vectorParty(v, "stranger");
        RanLog ran = new RanLog();
        List<Map<String, Object>> orders = new ArrayList<>();
        Map<String, Object> trust = obj(operator.did(), operator.pin());
        AtomicReference<String> mode = new AtomicReference<>("");
        AtomicReference<Object> kept = new AtomicReference<>();
        AtomicReference<RobotTools> guard = new AtomicReference<>();

        RobotToolsOptions opts = robotOptions(robot);
        double[] where = c.containsKey("where") ? numbers(c.get("where")) : new double[] {0.5, 0.5, 0.5};
        opts.where(() -> where);
        Boolean near = false;
        if (c.containsKey("nearHumans")) {
            near = c.get("nearHumans") instanceof Boolean b ? b : null;
        }
        Boolean nearNow = near;
        opts.nearHumans(() -> nearNow);
        if (c.get("stops") instanceof List<?> names) {
            List<Object> stops = new ArrayList<>();
            for (Object n : names) {
                stops.add(map(v.get("stops")).get((String) n));
            }
            opts.stops(() -> stops);
            opts.stopAuthorities(trust);
            if (c.get("fleet") instanceof List<?> f) {
                List<String> fleet = new ArrayList<>();
                for (Object n : f) {
                    fleet.add((String) n);
                }
                opts.fleet(fleet);
            }
        }
        if (c.get("heartbeat") instanceof String name) {
            Object beat = map(v.get("heartbeats")).get(name);
            opts.heartbeat(() -> beat instanceof Map<?, ?> ? map(beat) : null);
        }
        if (c.get("statusList") instanceof String name) {
            Map<String, Object> lists = map(map(v.get("statusLists")).get(name));
            opts.statusLists(u -> lists);
        }
        if (c.containsKey("resolve")) {
            Object said = c.get("resolve");
            opts.resolve((tool, args) -> "nan".equals(said)
                    // A point whose first number is not a number: it goes out as null.
                    ? obj("point", List.of(Double.NaN, 0.5, 0.5))
                    : map(said));
        }
        if (c.get("repeatWindow") instanceof Number w) {
            opts.repeatWindow(Duration.ofMillis((long) (w.doubleValue() * 1000)));
        }
        opts.approvers(obj(person.did(), person.pin()));
        opts.approvalTimeout(Duration.ofSeconds(10));
        opts.approve(r -> {
            switch (mode.get()) {
                case "none":
                    return null;
                case "supersede":
                    // New text or speech came while the person was deciding.
                    guard.get().supersede();
                    break;
                case "repeat":
                    return kept.get();
                default:
                    break;
            }
            Party who = "stranger".equals(mode.get()) ? stranger : person;
            String action = "otherCall".equals(mode.get()) ? r.actionId() + "-other" : r.actionId();
            String robotDid = "otherRobot".equals(mode.get()) ? "did:web:other-robot.example" : r.robotDid();
            String decision = "reject".equals(mode.get()) ? "reject" : "approve";
            List<Object> made = List.of(personApproval(who, action, robotDid, decision));
            kept.set(made);
            return made;
        });
        String grantName = c.get("grant") instanceof String g ? g : "main";
        Map<String, Object> grant = map(map(v.get("grants")).get(grantName));
        guard.set(new RobotTools(toolsKeeping(list(v.get("tools")), ran, orders), robot.did(), robot.seed(), grant, trust, opts));

        List<Object> out = new ArrayList<>();
        for (Object s : list(c.get("steps"))) {
            Map<String, Object> step = map(s);
            mode.set(step.get("approval") instanceof String a ? a : "");
            int before = ran.count();
            Map<String, Object> call = map(step.get("call"));
            String id = call.get("id") instanceof String i ? i : "";
            Map<String, Object> response = guard.get().call((String) call.get("name"), call.get("args"), id);
            List<Map<String, Object>> entries = guard.get().entries();
            Map<String, Object> entry = entries.get(entries.size() - 1);
            if ("already_done".equals(entry.get("decision"))) {
                Map<String, Object> output = map(RobotTools.plain(response.get("output")));
                output.put("repeat", timeFree((String) output.get("repeat")));
                response.put("output", output);
            }
            Map<String, Object> metadata = entry.get("metadata") instanceof Map<?, ?> m ? map(m) : Map.of();
            boolean called = ran.count() > before;
            Map<String, Object> answer = obj("decision", entry.get("decision"), "reasons", metadata.get("reasons"),
                    "response", response, "hardwareCalled", called);
            if (step.get("motor") instanceof List<?> commands) {
                // The robot's controller checks each motor command against the order.
                Map<String, Object> order = null;
                synchronized (orders) {
                    if (called && !orders.isEmpty()) {
                        order = orders.get(orders.size() - 1);
                    }
                }
                List<Object> checked = new ArrayList<>();
                for (Object m : commands) {
                    MotorCheck got = RobotTools.checkMotorCommand(order, robot.did(), trust, vectorMotorCommand(m, robot));
                    checked.add(obj("ok", got.ok(), "reasons", got.reasons()));
                }
                Object limits = null;
                if (order != null && order.get("credentialSubject") instanceof Map<?, ?> cs
                        && cs.get("intent") instanceof Map<?, ?> intent) {
                    limits = intent.get("handOffLimits");
                }
                answer.put("handOffLimits", limits);
                answer.put("motor", checked);
            }
            out.add(answer);
        }
        return out;
    }

    /** {@code v} written as JSON and read back, so values compare the way the vector holds them. */
    private static Object sameJson(Object v) {
        return JsonReader.parseStrict(GuardNative.write(RobotTools.plain(v)));
    }

    @Test
    void playsEverySharedCase() throws Exception {
        Map<String, Object> v = vector();
        List<Object> cases = list(v.get("cases"));
        assertEquals(55, cases.size());
        List<String> differ = new ArrayList<>();
        for (Object cv : cases) {
            Map<String, Object> c = map(cv);
            Object got = sameJson(playCase(v, c));
            List<Object> want = new ArrayList<>();
            for (Object s : list(c.get("steps"))) {
                want.add(map(s).get("expect"));
            }
            if (!same(got, sameJson(want))) {
                differ.add(c.get("name") + "\n  want " + GuardNative.write(RobotTools.plain(want))
                        + "\n  got  " + GuardNative.write(got));
            }
        }
        assertTrue(differ.isEmpty(), differ.size() + " cases differ:\n" + String.join("\n", differ));
    }

    /** The vector's tool (or setup tool) with this name. */
    private static Map<String, Object> vectorTool(Map<String, Object> v, String name) {
        List<Object> every = new ArrayList<>(list(v.get("tools")));
        every.addAll(list(v.get("setupTools")));
        return map(every.stream().filter(t -> name.equals(map(t).get("name"))).findFirst().orElseThrow());
    }

    /**
     * A guard on {@code grant} with the tools in {@code specs}, a place, an
     * approver and an approve function that answers nothing.
     */
    private static RobotTools setupGuard(Map<String, Object> v, Map<String, Object> grant, List<Object> specs,
            List<Map<String, Object>> orders) throws Exception {
        Party robot = vectorParty(v, "robot");
        Party person = vectorParty(v, "person");
        return new RobotTools(toolsKeeping(specs, new RanLog(), orders), robot.did(), robot.seed(), grant, operatorTrust(),
                robotOptions(robot)
                        .where(() -> new double[] {0.5, 0.5, 0.5})
                        .approvers(obj(person.did(), person.pin()))
                        .approve(r -> null));
    }

    /** The tool names a refusal asks to mark as needing approval. */
    private static List<Object> markNamed(String words) {
        int start = words.indexOf("so mark ");
        int end = words.indexOf(" needsApproval: true");
        assertTrue(start >= 0 && end > start, words);
        return new ArrayList<>(List.of(words.substring(start + "so mark ".length(), end).split(", ")));
    }

    /**
     * The limits the guard's hand-off tools that need no approval sign into
     * their orders: what the order of the first hand-off call that runs
     * carries (null when none runs or it carries none). A hand-off that needs
     * approval is refused here, since nobody approves.
     */
    private static Object handOffLimits(RobotTools guard, List<Object> specs, List<Map<String, Object>> orders) {
        for (Object s : specs) {
            Map<String, Object> spec = map(s);
            if (!(spec.get("robotTool") instanceof Map<?, ?> rt && rt.get("instruction") instanceof String)) {
                continue;
            }
            guard.call((String) spec.get("name"), obj("instruction", "wave"));
            Map<String, Object> order = orders.isEmpty() ? null : orders.get(orders.size() - 1);
            if (order != null) {
                return map(map(order.get("credentialSubject")).get("intent")).get("handOffLimits");
            }
        }
        return null;
    }

    @Test
    void guardBuildsOrRefusesEverySharedSetup() throws Exception {
        Map<String, Object> v = vector();
        List<Object> setups = list(v.get("setups"));
        assertEquals(17, setups.size());
        for (Object sv : setups) {
            Map<String, Object> setup = map(sv);
            List<Object> specs = new ArrayList<>();
            for (Object n : list(setup.get("tools"))) {
                specs.add(vectorTool(v, (String) n));
            }
            String grantName = setup.get("grant") instanceof String g ? g : "main";
            Map<String, Object> grant = map(map(v.get("grants")).get(grantName));
            List<Map<String, Object>> orders = new ArrayList<>();
            Map<String, Object> got;
            try (RobotTools guard = setupGuard(v, grant, specs, orders)) {
                got = obj("refused", false, "mark", List.of(), "handOffLimits", handOffLimits(guard, specs, orders));
            } catch (Vouch.VouchException e) {
                got = obj("refused", true, "mark", markNamed(e.getMessage()), "handOffLimits", null);
            }
            assertTrue(same(got, setup.get("expect")), setup.get("name") + ": want " + setup.get("expect") + ", got " + got);
        }
    }

    @Test
    void controllerChecksEverySharedOrder() throws Exception {
        Map<String, Object> v = vector();
        Party robot = vectorParty(v, "robot");
        List<Object> orders = list(v.get("orders"));
        assertEquals(9, orders.size());
        for (Object ov : orders) {
            Map<String, Object> played = map(ov);
            List<Object> got = new ArrayList<>();
            for (Object c : list(played.get("commands"))) {
                MotorCheck m = RobotTools.checkMotorCommand(map(played.get("order")), robot.did(), operatorTrust(),
                        vectorMotorCommand(c, robot));
                got.add(obj("ok", m.ok(), "reasons", m.reasons()));
            }
            assertTrue(same(sameJson(got), played.get("expect")),
                    played.get("name") + ": want " + played.get("expect") + ", got " + got);
        }
    }

    @Test
    void grantNamingAGripGatesItAndNarrowsTheHandOff() throws Exception {
        Map<String, Object> v = vector();
        Party operator = vectorParty(v, "operator");
        Party robot = vectorParty(v, "robot");
        Party person = vectorParty(v, "person");
        java.util.function.Function<List<String>, RobotGrantOptions> gating = gated -> new RobotGrantOptions()
                .robot(robot.did())
                .tools(List.of("move_arm", "grip", "open_gripper", "run_instruction"))
                .area(obj("type", "box", "minM", List.of(0L, 0L, 0L), "maxM", List.of(1L, 1L, 1L)))
                .limits(obj("maxForceN", 20L, "maxSpeedMps", 0.5))
                .needsApproval(gated)
                .valid(Duration.ofHours(1))
                .mldsaSecretKey(operator.mldsaSecret())
                .mldsaPublicKey(operator.mldsaPublic());
        Map<String, Object> grant = RobotTools.issueRobotGrant(operator.did(), operator.seed(), gating.apply(List.of("grip")));
        // A guard without the grip cannot tell what the grant's grip does.
        List<Object> bare = List.of(vectorTool(v, "move_arm"), vectorTool(v, "open_gripper"), vectorTool(v, "run_instruction"));
        Vouch.VouchException refused = assertThrows(Vouch.VouchException.class,
                () -> new RobotTools(toolsKeeping(bare, new RanLog(), null), robot.did(), robot.seed(), grant, operatorTrust(),
                        robotOptions(robot).where(() -> MIDDLE)).close());
        assertTrue(refused.getMessage().contains("so mark run_instruction needsApproval: true"), refused.getMessage());
        // A grip whose own definition asks no person: the grant gates it.
        Map<String, Object> freeGrip = new LinkedHashMap<>(vectorTool(v, "grip"));
        Map<String, Object> freeSpec = new LinkedHashMap<>(map(freeGrip.get("robotTool")));
        freeSpec.remove("needsApproval");
        freeGrip.put("robotTool", freeSpec);
        List<Object> specs = List.of(vectorTool(v, "move_arm"), freeGrip, vectorTool(v, "open_gripper"),
                vectorTool(v, "run_instruction"));
        RanLog ran = new RanLog();
        List<Map<String, Object>> orders = new ArrayList<>();
        try (RobotTools guard = new RobotTools(toolsKeeping(specs, ran, orders), robot.did(), robot.seed(), grant,
                operatorTrust(), robotOptions(robot)
                        .where(() -> MIDDLE)
                        .approvers(obj(person.did(), person.pin()))
                        .approve(r -> null))) {
            Map<String, Object> g = guard.call("grip", obj("force_n", 15L));
            assertTrue(g.get("error") instanceof String, "want the grip to wait for a person, got " + g);
            assertEquals(0, ran.count());
            Map<String, Object> r = guard.call("run_instruction", obj("instruction", "wave"));
            assertEquals("run_instruction ran", r.get("output"), r.toString());
        }
        assertEquals(1, orders.size());
        Map<String, Object> order = orders.get(0);
        Object limits = map(map(order.get("credentialSubject")).get("intent")).get("handOffLimits");
        assertTrue(same(obj("maxForceN", 0L, "maxSpeedMps", 0.5), limits), String.valueOf(limits));
        MotorCheck grip = RobotTools.checkMotorCommand(order, robot.did(), operatorTrust(),
                inside().robotKey(robot.pin()).forceN(15.0).speedMps(0.0));
        assertFalse(grip.ok());
        assertEquals(List.of("over_limits", "hand_off_limits: force_exceeded: 15N > 0N"), grip.reasons());
        assertThrows(Vouch.VouchException.class,
                () -> RobotTools.issueRobotGrant(operator.did(), operator.seed(), gating.apply(List.of("open_door"))));
    }

    /** Options with the robot's ML-DSA key pair. */
    private static RobotToolsOptions robotOptions(Party robot) {
        return new RobotToolsOptions()
                .mldsaSecretKey(robot.mldsaSecret())
                .mldsaPublicKey(robot.mldsaPublic());
    }

    /** A guard on the given grant, with a grip that needs a person. */
    private static RobotTools guardWith(RobotToolsOptions.Approver approve, Map<String, Object> grant,
            Map<String, Object> trust, Callable<?> stops, RanLog ran) throws Exception {
        Map<String, Object> v = vector();
        Party person = vectorParty(v, "person");
        Party operator = vectorParty(v, "operator");
        Party robot = vectorParty(v, "robot");
        RobotToolsOptions opts = robotOptions(robot)
                .where(() -> new double[] {0.5, 0.5, 0.5})
                .nearHumans(() -> false)
                .approvers(obj(person.did(), person.pin()))
                .approvalTimeout(Duration.ofSeconds(5))
                .approve(approve);
        if (stops != null) {
            opts.stops(stops).stopAuthorities(obj(operator.did(), operator.pin()));
        }
        return new RobotTools(vectorTools(v, ran), robot.did(), robot.seed(), grant, trust, opts);
    }

    private static Map<String, Object> operatorTrust() throws Exception {
        Party operator = vectorParty(vector(), "operator");
        return obj(operator.did(), operator.pin());
    }

    private static RobotToolsOptions.Approver approveBy(Party who) {
        return r -> List.of(personApproval(who, r.actionId(), r.robotDid(), "approve"));
    }

    private static Map<String, Object> mainGrant() throws Exception {
        return map(map(vector().get("grants")).get("main"));
    }

    private static Map<String, Object> moveArm() {
        return obj("x", 0.2, "y", 0.3, "z", 0.1, "speed_mps", 0.2);
    }

    private static String errorText(Map<String, Object> r) {
        assertTrue(r.get("error") instanceof String, "want a refusal, got " + r);
        return (String) r.get("error");
    }

    private static void assertHas(String words, String part) {
        assertTrue(words.contains(part), "want \"" + part + "\" in: " + words);
    }

    @Test
    void tamperedGrantNeverMovesTheRobot() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        Map<String, Object> grant = mainGrant();
        map(map(map(grant.get("toolGrant")).get("credentialSubject")).get("intent")).put("resource", "robot/everything");
        RobotTools guard = guardWith(approveBy(person), grant, operatorTrust(), null, ran);
        assertHas(errorText(guard.call("move_arm", moveArm())), "signed grant does not hold");
        grant = mainGrant();
        map(map(map(grant.get("areaGrant")).get("credentialSubject")).get("physicalScope")).put("maxForceN", 500L);
        guard = guardWith(approveBy(person), grant, operatorTrust(), null, ran);
        assertHas(errorText(guard.call("grip", obj("force_n", 100L))), "signed work area does not hold");
        assertEquals(0, ran.count());
    }

    @Test
    void grantCheckedWithTheWrongKeyIsRefused() throws Exception {
        Map<String, Object> v = vector();
        Party operator = vectorParty(v, "operator");
        Party stranger = vectorParty(v, "stranger");
        RanLog ran = new RanLog();
        Map<String, Object> trust = obj(operator.did(), stranger.pin());
        RobotTools guard = guardWith(approveBy(vectorParty(v, "person")), mainGrant(), trust, null, ran);
        assertHas(errorText(guard.call("move_arm", moveArm())), "signed grant does not hold");
        assertEquals(0, ran.count());
    }

    @Test
    void approvalWorksOnceAndForItsOwnCallOnly() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        AtomicReference<Object> first = new AtomicReference<>();
        RobotTools guard = guardWith(r -> {
            // The approval of the call before, sent again.
            if (first.get() != null) {
                return first.get();
            }
            first.set(List.of(personApproval(person, r.actionId(), r.robotDid(), "approve")));
            return first.get();
        }, mainGrant(), operatorTrust(), null, ran);
        Map<String, Object> r = guard.call("grip", obj("force_n", 10L), "call-1");
        assertEquals("grip ran", r.get("output"), r.toString());
        // The same arguments, the same approval: refused.
        assertHas(errorText(guard.call("grip", obj("force_n", 10L), "call-1")), "does not hold for this exact call");
        // Another call with that approval: refused.
        assertHas(errorText(guard.call("grip", obj("force_n", 12L), "call-2")), "does not hold for this exact call");
        assertEquals(1, ran.count());
    }

    @Test
    void stopArrivingWhileAPersonDecidesRefusesTheCall() throws Exception {
        Map<String, Object> v = vector();
        Party person = vectorParty(v, "person");
        RanLog ran = new RanLog();
        List<Object> stops = new ArrayList<>();
        Object stop = map(v.get("stops")).get("forRobot");
        RobotTools guard = guardWith(r -> {
            // The operator hits the emergency stop while the person approves.
            synchronized (stops) {
                stops.add(stop);
            }
            return List.of(personApproval(person, r.actionId(), r.robotDid(), "approve"));
        }, mainGrant(), operatorTrust(), () -> {
            synchronized (stops) {
                return new ArrayList<>(stops);
            }
        }, ran);
        assertHas(errorText(guard.call("grip", obj("force_n", 10L))), "emergency stop");
        assertEquals(0, ran.count());
    }

    @Test
    void stopsThatCannotBeReadCountAsAStop() throws Exception {
        Map<String, Object> v = vector();
        RanLog ran = new RanLog();
        List<Callable<?>> feeds = List.of(
                () -> List.of(obj("not", "a stop")),
                () -> {
                    throw new java.io.IOException("the stop feed is down");
                },
                () -> {
                    throw new AssertionError("the stop feed crashed");
                });
        for (Callable<?> stops : feeds) {
            RobotTools guard = guardWith(approveBy(vectorParty(v, "person")), mainGrant(), operatorTrust(), stops, ran);
            assertHas(errorText(guard.call("move_arm", moveArm())), "emergency stop");
        }
        assertEquals(0, ran.count());
    }

    private static final double[] MIDDLE = {0.5, 0.5, 0.5};

    /**
     * A command inside the work area. grip needs a person and the tools that
     * run without one use no force, so a command handed to the controller uses
     * none either.
     */
    private static MotorCommand inside() {
        return new MotorCommand().point(MIDDLE).forceN(0.0).speedMps(0.2).nearHumans(false);
    }

    @Test
    void handOffOrderIsCheckedByTheRobotController() throws Exception {
        Map<String, Object> v = vector();
        Party robot = vectorParty(v, "robot");
        Party person = vectorParty(v, "person");
        RanLog ran = new RanLog();
        List<RobotTool> tools = vectorTools(v, ran);
        assertEquals("run_instruction", tools.get(5).spec().get("name"));
        AtomicReference<Map<String, Object>> order = new AtomicReference<>();
        tools.set(5, new RobotTool(tools.get(5).spec(), call -> {
            order.set(call.order());
            return "handed over";
        }));
        RobotTools guard = new RobotTools(tools, robot.did(), robot.seed(), mainGrant(), operatorTrust(),
                robotOptions(robot)
                        .where(() -> MIDDLE)
                        .approvers(obj(person.did(), person.pin()))
                        .approve(r -> null));
        Map<String, Object> r = guard.call("run_instruction", obj("instruction", "pick up the cup"));
        assertEquals("handed over", r.get("output"), r.toString());
        assertNotNull(order.get());

        MotorCheck ok = RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside().robotKey(robot.pin()));
        assertTrue(ok.ok(), ok.reasons().toString());
        assertEquals("pick up the cup", ok.instruction());
        // grip needs a person, and the tools that run without one use no force,
        // so a step handed to the controller may use no force either.
        Map<String, Object> limits = map(map(map(order.get().get("credentialSubject")).get("intent")).get("handOffLimits"));
        assertEquals(0.0, ((Number) limits.get("maxForceN")).doubleValue());
        assertEquals(0.5, ((Number) limits.get("maxSpeedMps")).doubleValue());
        MotorCommand grip = inside().robotKey(robot.pin()).forceN(15.0).speedMps(0.0);
        assertEquals(List.of("over_limits", "hand_off_limits: force_exceeded: 15N > 0N"),
                RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), grip).reasons());
        // A command that does not say its force, or whose force is not a number: refused.
        assertFalse(RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside().robotKey(robot.pin()).forceN(null)).ok());
        assertFalse(RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside().robotKey(robot.pin()).forceN(Double.NaN)).ok());
        // The limits taken out of the order, or raised: the order no longer holds.
        for (Object changed : new Object[] {null, obj("maxForceN", 20L)}) {
            Map<String, Object> widened = map(RobotTools.plain(order.get()));
            Map<String, Object> intent = map(map(widened.get("credentialSubject")).get("intent"));
            if (changed == null) {
                intent.remove("handOffLimits");
            } else {
                intent.put("handOffLimits", changed);
            }
            assertEquals(List.of("order_not_verified"),
                    RobotTools.checkMotorCommand(widened, robot.did(), operatorTrust(), grip).reasons());
        }
        // A did:key robot with another key given: refused.
        assertEquals(List.of("order_not_verified"), RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(),
                inside().robotKey(vectorParty(v, "stranger").pin())).reasons());
        // A did:key robot's ML-DSA key is not in its DID, so it needs its pin.
        assertEquals(List.of("order_not_verified"),
                RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside()).reasons());
        assertEquals(List.of("outside_area"),
                RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside().robotKey(robot.pin()).point(2, 0.5, 0.5)).reasons());
        assertFalse(RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(),
                inside().robotKey(robot.pin()).point(Double.NaN, 0.5, 0.5)).ok());
        MotorCheck fast = RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), inside().robotKey(robot.pin()).speedMps(3.0));
        assertFalse(fast.reasons().isEmpty());
        assertEquals("over_limits", fast.reasons().get(0));
        Map<String, Object> tampered = map(RobotTools.plain(order.get()));
        map(map(tampered.get("credentialSubject")).get("intent")).put("instruction", "throw the cup");
        assertEquals(List.of("order_not_verified"),
                RobotTools.checkMotorCommand(tampered, robot.did(), operatorTrust(), inside().robotKey(robot.pin())).reasons());
        MotorCommand stopped = inside().robotKey(robot.pin()).stops(List.of(map(v.get("stops")).get("forRobot"))).stopAuthorities(operatorTrust());
        assertEquals(List.of("stopped"), RobotTools.checkMotorCommand(order.get(), robot.did(), operatorTrust(), stopped).reasons());
    }

    @Test
    void peerMessageIsReadOnceAndOnlyUnchanged() throws Exception {
        Map<String, Object> v = vector();
        Party robot = vectorParty(v, "robot");
        Party other = vectorParty(v, "person");
        Party stranger = vectorParty(v, "stranger");
        RanLog ran = new RanLog();
        RobotTools guard = new RobotTools(vectorTools(v, ran), robot.did(), robot.seed(), mainGrant(), operatorTrust(),
                robotOptions(robot)
                        .where(() -> MIDDLE)
                        .approvers(obj(other.did(), other.pin()))
                        .approve(r -> null)
                        .peers(obj(other.did(), other.pin())));
        Map<String, Object> message = RobotTools.robotPeerMessage(other.did(), other.seed(), other.mldsaSecret(), other.mldsaPublic(), robot.did(), "the shelf is clear");
        assertEquals(Optional.of("the shelf is clear"), guard.readPeerMessage(message));
        // The same message again: dropped.
        assertEquals(Optional.empty(), guard.readPeerMessage(message));
        Map<String, Object> changed = map(RobotTools.plain(RobotTools.robotPeerMessage(other.did(), other.seed(), other.mldsaSecret(), other.mldsaPublic(), robot.did(), "go")));
        changed.put("text", "drive into the wall");
        assertEquals(Optional.empty(), guard.readPeerMessage(changed));
        // From a robot this one does not know: dropped.
        Map<String, Object> unknown = RobotTools.robotPeerMessage(stranger.did(), stranger.seed(), stranger.mldsaSecret(), stranger.mldsaPublic(), robot.did(), "hello");
        assertEquals(Optional.empty(), guard.readPeerMessage(unknown));
        List<Object> decisions = new ArrayList<>();
        for (Map<String, Object> e : guard.entries()) {
            decisions.add(e.get("decision"));
        }
        assertEquals(List.of("accepted", "refused", "refused", "refused"), decisions);
        Map<String, Object> record = guard.signedRecord();
        assertNotNull(record);
        assertEquals(2, ((List<?>) record.get("proof")).size());
        assertEquals(4L, ((Number) record.get("count")).longValue());
    }

    @Test
    void freshHeartbeatRunsAndForgedOneDoesNot() throws Exception {
        Map<String, Object> v = vector();
        Party robot = vectorParty(v, "robot");
        Party stranger = vectorParty(v, "stranger");
        Party person = vectorParty(v, "person");
        Object digest = map(map(map(v.get("heartbeats")).get("stale")).get("credentialSubject")).get("motionDigest");
        for (Object[] c : new Object[][] {{robot, true}, {stranger, false}}) {
            // A heartbeat in the robot's name, signed with who's key.
            Party who = (Party) c[0];
            boolean runs = (Boolean) c[1];
            Map<String, Object> p = obj("robotDid", robot.did(), "sessionId", "urn:uuid:session-2", "intervalIndex", 0L,
                    "intervalSeconds", 10L, "motionDigest", digest,
                    "validFrom", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                    "mldsaSecretKey", who.mldsaSecretB64(), "mldsaPublicKey", who.mldsaPublicB64());
            Map<String, Object> beat = JsonReader.objectStrict(VouchRobotics.buildRobotHeartbeat(who.seedB64(), GuardNative.write(p)));
            RanLog ran = new RanLog();
            RobotTools guard = new RobotTools(vectorTools(v, ran), robot.did(), robot.seed(), mainGrant(), operatorTrust(),
                    robotOptions(robot)
                            .where(() -> MIDDLE)
                            .nearHumans(() -> false)
                            .approvers(obj(person.did(), person.pin()))
                            .approve(r -> null)
                            .heartbeat(() -> beat));
            Map<String, Object> r = guard.call("move_arm", moveArm());
            assertEquals(runs, r.containsKey("output"), r.toString());
            assertEquals(runs ? 1 : 0, ran.count());
        }
    }

    @Test
    void cancellationReplacesAWaitingCall() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        AtomicReference<RobotTools> guard = new AtomicReference<>();
        guard.set(guardWith(r -> {
            // The Live session cancels this call while the person decides.
            guard.get().respond(obj("ids", List.of(r.callId())));
            return List.of(personApproval(person, r.actionId(), r.robotDid(), "approve"));
        }, mainGrant(), operatorTrust(), null, ran));
        List<Map<String, Object>> answers = guard.get().respond(obj("functionCalls",
                List.of(obj("id", "fc-1", "name", "grip", "args", obj("force_n", 10L)))));
        assertEquals(1, answers.size());
        assertEquals("fc-1", answers.get(0).get("id"));
        assertHas(errorText(map(answers.get(0).get("response"))), "Vouch Protocol refused grip");
        assertEquals(0, ran.count());
    }

    private static Map<String, Object> webGrant(Party issuer, Party robot) {
        return RobotTools.issueRobotGrant(issuer.did(), issuer.seed(), new RobotGrantOptions()
                .robot(robot.did())
                .mldsaSecretKey(issuer.mldsaSecret())
                .mldsaPublicKey(issuer.mldsaPublic())
                .tools(List.of("move_arm", "grip", "run_instruction"))
                .area(obj("type", "box", "minM", List.of(0L, 0L, 0L), "maxM", List.of(1L, 1L, 1L)))
                .limits(obj("maxForceN", 20L, "maxSpeedMps", 0.5))
                .valid(Duration.ofHours(1)));
    }

    private static RobotTools webGuard(Party robot, Map<String, Object> grant, Map<String, Object> trust,
            List<RobotTool> tools) throws Exception {
        Party person = vectorParty(vector(), "person");
        return new RobotTools(tools, robot.did(), robot.seed(), grant, trust, robotOptions(robot)
                .where(() -> MIDDLE)
                .nearHumans(() -> false)
                .approvers(obj(person.did(), person.pin()))
                .approve(r -> null));
    }

    @Test
    void didWebRobotMovesUnderADidWebOperatorGrant() throws Exception {
        Party operator = webParty("operator.example");
        Party robot = webParty("robot.example");
        RanLog ran = new RanLog();
        Map<String, Object> trust = obj(operator.did(), operator.pin());
        RobotTools guard = webGuard(robot, webGrant(operator, robot), trust, vectorTools(vector(), ran));
        Map<String, Object> r = guard.call("move_arm", moveArm());
        assertEquals("move_arm ran", r.get("output"), r.toString());
        assertEquals(1, ran.count());
    }

    @Test
    void didWebGrantFromAnOperatorTheRobotDoesNotTrustIsRefused() throws Exception {
        Party operator = webParty("operator.example");
        Party stranger = webParty("stranger.example");
        Party robot = webParty("robot.example");
        RanLog ran = new RanLog();
        Map<String, Object> trust = obj(operator.did(), operator.pin());
        RobotTools guard = webGuard(robot, webGrant(stranger, robot), trust, vectorTools(vector(), ran));
        assertHas(errorText(guard.call("move_arm", moveArm())), "signed grant does not hold");
        assertEquals(0, ran.count());
    }

    @Test
    void didWebRobotHandsOffAndItsControllerChecksWithItsKey() throws Exception {
        Party operator = webParty("operator.example");
        Party robot = webParty("robot.example");
        RanLog ran = new RanLog();
        Map<String, Object> trust = obj(operator.did(), operator.pin());
        List<RobotTool> tools = vectorTools(vector(), ran);
        AtomicReference<Map<String, Object>> order = new AtomicReference<>();
        tools.set(5, new RobotTool(tools.get(5).spec(), call -> {
            order.set(call.order());
            return "handed over";
        }));
        RobotTools guard = webGuard(robot, webGrant(operator, robot), trust, tools);
        Map<String, Object> r = guard.call("run_instruction", obj("instruction", "pick up the cup"));
        assertEquals("handed over", r.get("output"), r.toString());
        assertNotNull(order.get());

        MotorCheck got = RobotTools.checkMotorCommand(order.get(), robot.did(), trust, inside().robotKey(robot.pin()));
        assertTrue(got.ok(), got.reasons().toString());
        // Without the robot's key a did:web order cannot be checked.
        assertEquals(List.of("robot_key_needed"),
                RobotTools.checkMotorCommand(order.get(), robot.did(), trust, inside()).reasons());
        // Another key (a stranger's, the operator's): refused.
        for (Map<String, Object> key : List.of(webParty("robot.example").pin(), operator.pin())) {
            assertEquals(List.of("order_not_verified"), RobotTools.checkMotorCommand(order.get(), robot.did(), trust,
                    inside().robotKey(key)).reasons());
        }
        // The robot's key never lets the robot start a grant.
        Map<String, Object> self = obj(robot.did(), robot.pin());
        assertEquals(List.of("order_not_verified"), RobotTools.checkMotorCommand(order.get(), robot.did(), self,
                inside().robotKey(robot.pin())).reasons());
    }

    /** The robot with the main grant, a person who approves and a clock. */
    private static RobotToolsOptions plainOptions(RobotToolsOptions.Approver approve) throws Exception {
        Party person = vectorParty(vector(), "person");
        return robotOptions(vectorParty(vector(), "robot"))
                .where(() -> MIDDLE)
                .nearHumans(() -> false)
                .approvers(obj(person.did(), person.pin()))
                .approvalTimeout(Duration.ofSeconds(5))
                .approve(approve);
    }

    private static RobotTools guardOf(List<RobotTool> tools, RobotToolsOptions options) throws Exception {
        Party robot = vectorParty(vector(), "robot");
        return new RobotTools(tools, robot.did(), robot.seed(), mainGrant(), operatorTrust(), options);
    }

    @Test
    void failingRecordSinkStopsTheRobot() throws Exception {
        Party other = vectorParty(vector(), "person");
        Party robot = vectorParty(vector(), "robot");
        RanLog ran = new RanLog();
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> null)
                .peers(obj(other.did(), other.pin()))
                .onRecord(line -> {
                    throw new java.io.IOException("the disk is full");
                }));
        String words = errorText(guard.call("move_arm", moveArm()));
        assertHas(words, "its record could not be written");
        assertEquals(Optional.empty(), guard.readPeerMessage(
                RobotTools.robotPeerMessage(other.did(), other.seed(), other.mldsaSecret(), other.mldsaPublic(), robot.did(), "go")));
        // A refusal still stands.
        assertHas(errorText(guard.call("move_arm", obj("x", 9.0, "y", 0.3, "z", 0.1, "speed_mps", 0.2))), "refused");
        assertEquals(0, ran.count());
        assertEquals("", guard.trailText());
        assertTrue(guard.entries().isEmpty());
    }

    @Test
    void recordSinkGetsEveryTrailLine() throws Exception {
        RanLog ran = new RanLog();
        List<String> lines = new ArrayList<>();
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> null).onRecord(lines::add));
        assertEquals("move_arm ran", guard.call("move_arm", moveArm()).get("output"));
        errorText(guard.call("grip", obj("force_n", 10L)));
        assertEquals(2, lines.size());
        assertEquals(String.join("\n", lines) + "\n", guard.trailText());
    }

    /** A clock the test moves forward. */
    private static final class MovedClock extends Clock {
        volatile Instant at = Instant.now();

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return at;
        }
    }

    @Test
    void peerMessageWhoseRecordIsNotWrittenIsRefused() throws Exception {
        Party other = vectorParty(vector(), "person");
        Party robot = vectorParty(vector(), "robot");
        // The message is signed before the guard's clock is set, so the guard
        // never reads it as sent from a later second than its own clock.
        Map<String, Object> message = RobotTools.robotPeerMessage(
                other.did(), other.seed(), other.mldsaSecret(), other.mldsaPublic(), robot.did(), "go");
        MovedClock clock = new MovedClock();
        MemoryReplayStore seen = new MemoryReplayStore();
        // Once the store is asked, the clock moves past the largest time the
        // core reads, so the audit trail cannot write the message's record.
        ReplayStore jump = (key, until, now) -> {
            clock.at = Instant.ofEpochMilli((1L << 53) + 1000);
            return seen.checkAndMark(key, until, now);
        };
        RobotTools guard = guardOf(vectorTools(vector(), new RanLog()), plainOptions(r -> null)
                .peers(obj(other.did(), other.pin()))
                .peerReplayStore(jump)
                .clock(clock));
        assertEquals(Optional.empty(), guard.readPeerMessage(message));
        assertTrue(guard.entries().isEmpty());
    }

    @Test
    void approvalAfterItsWaitIsRefused() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        MovedClock clock = new MovedClock();
        Instant start = clock.at;
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> {
            clock.at = start.plusSeconds(20);
            return List.of(personApproval(person, r.actionId(), r.robotDid(), "approve"));
        }).clock(clock));
        assertHas(errorText(guard.call("grip", obj("force_n", 10L))), "no person approved it in time");
        assertEquals(0, ran.count());
    }

    @Test
    void recheckIsBoundToTheCheckedCall() throws Exception {
        RanLog ran = new RanLog();
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> null));
        Map<String, Object> first = guard.check("grip", obj("force_n", 10L), "call-1", null);
        assertEquals(true, first.get("ok"), first.toString());
        assertEquals(true, guard.check("grip", first.get("arguments"), "call-1", first).get("ok"));
        for (Map<String, Object> again : List.of(
                guard.check("grip", obj("force_n", 11L), "call-1", first),
                guard.check("grip", first.get("arguments"), "call-2", first))) {
            assertEquals(false, again.get("ok"), again.toString());
            assertEquals(List.of("grant_not_verified"), map(again.get("decision")).get("reasons"));
        }
    }

    @Test
    void changingTheArgumentsWhileAPersonDecidesChangesNothing() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        List<RobotTool> tools = vectorTools(vector(), ran);
        AtomicReference<Object> moved = new AtomicReference<>();
        assertEquals("grip", tools.get(1).spec().get("name"));
        tools.set(1, new RobotTool(tools.get(1).spec(), call -> {
            moved.set(call.arguments().get("force_n"));
            return "held";
        }));
        Map<String, Object> mine = obj("force_n", 10L);
        RobotTools guard = guardOf(tools, plainOptions(r -> {
            mine.put("force_n", 500L);
            return List.of(personApproval(person, r.actionId(), r.robotDid(), "approve"));
        }));
        Map<String, Object> r = guard.call("grip", mine);
        assertEquals("held", r.get("output"), r.toString());
        assertEquals(10L, ((Number) moved.get()).longValue());
    }

    @Test
    void declarationsMatchTheSharedOnes() throws Exception {
        Path p = Paths.get("..", "..", "test-vectors", "gemini-robotics", "declarations.json");
        Object want = JsonReader.parseStrict(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        RanLog ran = new RanLog();
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> null));
        assertEquals(want, guard.declarations());
        // Each call gives a fresh copy: changing one leaves the guard's alone.
        guard.declarations().get(0).put("name", "changed");
        map(guard.declarations().get(0).get("parameters")).put("required", List.of());
        assertEquals(want, guard.declarations());
    }

    private static byte[] seedOf(RobotTools guard) throws Exception {
        return keyOf(guard, "seed");
    }

    private static byte[] keyOf(RobotTools guard, String field) throws Exception {
        java.lang.reflect.Field f = RobotTools.class.getDeclaredField(field);
        f.setAccessible(true);
        return (byte[]) f.get(guard);
    }

    @Test
    void closeWipesTheSeedAndRefusesLaterCalls() throws Exception {
        RanLog ran = new RanLog();
        RobotTools guard = guardOf(vectorTools(vector(), ran), plainOptions(r -> null));
        assertEquals("move_arm ran", guard.call("move_arm", moveArm()).get("output"));
        guard.close();
        guard.close();
        org.junit.jupiter.api.Assertions.assertArrayEquals(new byte[32], seedOf(guard));
        org.junit.jupiter.api.Assertions.assertArrayEquals(new byte[2560], keyOf(guard, "mldsaSecret"));
        assertThrows(IllegalStateException.class, () -> guard.call("move_arm", moveArm()));
        assertThrows(IllegalStateException.class,
                () -> guard.respond(obj("name", "move_arm", "args", moveArm())));
        assertThrows(IllegalStateException.class, () -> guard.readPeerMessage(obj()));
        assertThrows(IllegalStateException.class, guard::signedRecord);
        assertEquals(1, ran.count());
        assertEquals(1, guard.entries().size());
    }

    @Test
    void closeWhileAPersonDecidesRefusesTheCall() throws Exception {
        Party person = vectorParty(vector(), "person");
        RanLog ran = new RanLog();
        AtomicReference<RobotTools> guard = new AtomicReference<>();
        guard.set(guardOf(vectorTools(vector(), ran), plainOptions(r -> {
            guard.get().close();
            return List.of(personApproval(person, r.actionId(), r.robotDid(), "approve"));
        })));
        errorText(guard.get().call("grip", obj("force_n", 10L)));
        assertEquals(0, ran.count());
    }

    /** Leaves the credential with its Ed25519 proof alone. */
    private static void dropMldsaProof(Map<String, Object> credential) {
        List<Object> proofs = list(credential.get("proof"));
        List<Object> kept = new ArrayList<>();
        for (Object p : proofs) {
            if (!((String) map(p).get("cryptosuite")).startsWith("mldsa")) {
                kept.add(p);
            }
        }
        assertEquals(proofs.size() - 1, kept.size(), "the credential had no ML-DSA proof");
        // One proof is written as an object, as an Ed25519-only signer writes it.
        credential.put("proof", kept.get(0));
    }

    @Test
    void grantWithoutItsMldsaProofNeverMovesTheRobot() throws Exception {
        Party person = vectorParty(vector(), "person");
        for (String part : List.of("toolGrant", "areaGrant")) {
            RanLog ran = new RanLog();
            Map<String, Object> grant = mainGrant();
            dropMldsaProof(map(grant.get(part)));
            RobotTools guard = guardWith(approveBy(person), grant, operatorTrust(), null, ran);
            errorText(guard.call("move_arm", moveArm()));
            assertEquals(0, ran.count());
        }
    }

    @Test
    void stopWithItsEd25519ProofAloneStillStops() throws Exception {
        Map<String, Object> v = vector();
        Map<String, Object> stop = map(map(v.get("stops")).get("forRobot"));
        dropMldsaProof(stop);
        RanLog ran = new RanLog();
        RobotTools guard = guardWith(approveBy(vectorParty(v, "person")), mainGrant(), operatorTrust(),
                () -> List.of(stop), ran);
        assertHas(errorText(guard.call("move_arm", moveArm())), "emergency stop");
        assertEquals(0, ran.count());
    }

    @Test
    void robotWithNoMldsaKeyDoesNotStartByDefault() throws Exception {
        Map<String, Object> v = vector();
        Party robot = vectorParty(v, "robot");
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> new RobotTools(
                vectorTools(v, new RanLog()), robot.did(), robot.seed(), mainGrant(), operatorTrust(), null));
        assertHas(e.getMessage(), "this signer holds no post-quantum key");
        assertThrows(IllegalArgumentException.class, () -> new RobotTools(vectorTools(v, new RanLog()), robot.did(),
                robot.seed(), mainGrant(), operatorTrust(),
                new RobotToolsOptions().mldsaPublicKey(robot.mldsaPublic())));
    }

    @Test
    void ed25519OnlyGrantNeedsTheLoggedOptOut() throws Exception {
        Party operator = webParty("operator.example");
        Party robot = webParty("robot.example");
        Map<String, Object> grant = RobotTools.issueRobotGrant(operator.did(), operator.seed(), new RobotGrantOptions()
                .robot(robot.did())
                .tools(List.of("move_arm", "run_instruction"))
                .area(obj("type", "box", "minM", List.of(0L, 0L, 0L), "maxM", List.of(1L, 1L, 1L)))
                .limits(obj("maxForceN", 20L, "maxSpeedMps", 0.5))
                .valid(Duration.ofHours(1))
                .postQuantum(false));
        Map<String, Object> trust = obj(operator.did(), operator.pub());

        // The default guard refuses the Ed25519-only grant.
        RanLog ran = new RanLog();
        RobotTools strict = webGuard(robot, grant, trust, vectorTools(vector(), ran));
        errorText(strict.call("move_arm", moveArm()));
        assertEquals(0, ran.count());

        List<RobotTool> tools = vectorTools(vector(), ran);
        AtomicReference<Map<String, Object>> order = new AtomicReference<>();
        tools.set(5, new RobotTool(tools.get(5).spec(), call -> {
            order.set(call.order());
            return "handed over";
        }));
        List<String> logged = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                synchronized (logged) {
                    logged.add(record.getMessage());
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("vouch.guard");
        logger.addHandler(handler);
        MotorCheck got;
        try (RobotTools guard = new RobotTools(tools, robot.did(), robot.seed(), grant, trust,
                new RobotToolsOptions()
                        .where(() -> MIDDLE)
                        .nearHumans(() -> false)
                        .approvers(obj(operator.did(), operator.pub()))
                        .approve(r -> null)
                        .postQuantum(false))) {
            assertEquals("move_arm ran", guard.call("move_arm", moveArm()).get("output"));
            assertEquals("handed over", guard.call("run_instruction", obj("instruction", "wave")).get("output"));
            got = RobotTools.checkMotorCommand(order.get(), robot.did(), trust,
                    inside().postQuantum(false).robotKey(obj("ed25519", robot.pub())));
        } finally {
            logger.removeHandler(handler);
        }
        assertTrue(got.ok(), got.reasons().toString());
        String all = String.join("\n", logged);
        assertHas(all, "The robot tools guard runs with postQuantum: false");
        assertHas(all, "The motor check runs with postQuantum: false");
    }
}
