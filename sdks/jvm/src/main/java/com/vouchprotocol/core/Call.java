package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One call that a {@link Guard} is asked about: what the caller wants to do,
 * and what it wants to do it to. Fill it in from the request itself, never
 * from the credential.
 *
 * <pre>
 *   new Call("read_customer", "customers/7")
 *   new Call("transfer", "accounts/7").amount(250).tier("critical")
 * </pre>
 */
public final class Call {

    private final String action;
    private final String resource;
    private String target;
    private String tier;
    private Double amount;
    private boolean consume = true;
    private String livePass;
    private String sessionProof;
    private String peerSpiffeId;
    private String spiffeBinding;
    private String arguments;
    private List<byte[]> peerCertificate;
    private List<String> callersByName;

    /**
     * A call.
     *
     * @param action the name of the tool or the action
     * @param resource what it acts on. The credential must name exactly this.
     */
    public Call(String action, String resource) {
        this.action = action;
        this.resource = resource;
    }

    /**
     * The target the credential must name, when it is not the policy's own.
     *
     * @param target the name callers sign for
     * @return this call
     */
    public Call target(String target) {
        this.target = target;
        return this;
    }

    /**
     * How much is at stake, when it is not what the rule says.
     *
     * @param tier {@code routine}, {@code sensitive} or {@code critical}
     * @return this call
     */
    public Call tier(String tier) {
        this.tier = tier;
        return this;
    }

    /**
     * What this call really spends, read from its own arguments. The
     * credential must then state the same amount, so a spending cap holds for
     * what is really spent.
     *
     * @param amount the amount
     * @return this call
     */
    public Call amount(double amount) {
        this.amount = amount;
        return this;
    }

    /**
     * Whether the credential is used up by this call. It is, unless you say
     * false here, which is only for a published document that is shown again
     * and again, such as an agent card.
     *
     * @param consume false to leave the credential good for another check
     * @return this call
     */
    public Call consume(boolean consume) {
        this.consume = consume;
        return this;
    }

    /**
     * The live pass that came with the call.
     *
     * @param livePassJson the live pass as JSON text, or a JSON list of copies
     * @return this call
     */
    public Call livePass(String livePassJson) {
        this.livePass = livePassJson;
        return this;
    }

    /**
     * The session proof that came with a call under a job card counted at a
     * vitals service. The session key its job pass names made it.
     *
     * @param sessionProofJson the session proof as JSON text
     * @return this call
     */
    public Call sessionProof(String sessionProofJson) {
        this.sessionProof = sessionProofJson;
        return this;
    }

    /**
     * The caller's workload, as your server read it from its mTLS certificate.
     * A guard with no {@link SpiffeBindings} refuses a call that has one.
     *
     * @param id the SPIFFE ID
     * @return this call
     */
    public Call peerSpiffeId(String id) {
        this.peerSpiffeId = id;
        return this;
    }

    /**
     * A {@code VouchSpiffeBinding} that came with the call.
     *
     * @param bindingJson the binding as JSON text
     * @return this call
     */
    public Call spiffeBinding(String bindingJson) {
        this.spiffeBinding = bindingJson;
        return this;
    }

    /**
     * The call's arguments, for a call under a job card: the card's lines
     * read them, and the counter counts them. Such a call signs
     * {@link Job#callResource} of these arguments, so give that as the
     * call's resource.
     *
     * @param argumentsJson the arguments, as the text of a JSON object
     * @return this call
     */
    public Call arguments(String argumentsJson) {
        this.arguments = argumentsJson;
        return this;
    }

    /** The arguments as the job step reads them, or null when none were given. */
    Map<String, Object> jobArguments() {
        String given = arguments;
        return given == null ? null : JsonReader.objectStrict(given);
    }

    /**
     * The client certificate the caller's TLS connection showed, in DER, leaf
     * first. When it is set, or the guard reads certificates
     * ({@link Guard.Options#peerCertificate}), the workload comes from it
     * alone and {@link #peerSpiffeId} is ignored.
     *
     * @param chain the certificates, each {@code getEncoded()}
     * @return this call
     */
    public Call peerCertificate(List<byte[]> chain) {
        this.peerCertificate = chain == null ? null : new ArrayList<>(chain);
        return this;
    }

    /**
     * The DIDs your own code gives something to, outside the policy (a role for
     * one DID, say). The guard checks a call by one of them as it does one by a
     * DID its policy names.
     *
     * @param dids the DIDs
     * @return this call
     */
    public Call callersByName(Collection<String> dids) {
        this.callersByName = dids == null ? null : new ArrayList<>(dids);
        return this;
    }

    List<byte[]> certificate() {
        return peerCertificate;
    }

    String action() {
        return action;
    }

    String resource() {
        return resource;
    }

    /** The call as the core reads it. The guard takes this once, so a later change counts for nothing. */
    Map<String, Object> toJson() {
        Map<String, Object> call = new LinkedHashMap<>();
        call.put("action", action);
        call.put("resource", resource);
        putGiven(call, "target", target);
        putGiven(call, "tier", tier);
        putGiven(call, "amount", amount);
        call.put("consume", consume);
        String pass = livePass;
        if (pass != null) call.put("livePass", JsonReader.parseStrict(pass));
        String proof = sessionProof;
        if (proof != null) call.put("sessionProof", JsonReader.parseStrict(proof));
        putGiven(call, "peerSpiffeId", peerSpiffeId);
        String binding = spiffeBinding;
        if (binding != null) call.put("spiffeBinding", JsonReader.parseStrict(binding));
        List<String> named = callersByName;
        if (named != null && !named.isEmpty()) call.put("callersByName", new ArrayList<>(named));
        return call;
    }

    private static void putGiven(Map<String, Object> call, String name, Object value) {
        if (value != null) call.put(name, value);
    }
}
